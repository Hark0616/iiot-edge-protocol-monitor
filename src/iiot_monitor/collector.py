"""Multi-unit Modbus edge collector with deadband filtering, quality tagging, and store-and-forward."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .buffer import StoreAndForwardBuffer
from .publisher import Publisher


class SignalQuality(str, Enum):
    """Standardized IIoT telemetry signal quality states."""

    GOOD = "GOOD"
    STALE = "STALE"
    BAD = "BAD"


class ModbusReader(ABC):
    """Pluggable Modbus polling transport for master/satellite PLC topologies."""

    @abstractmethod
    def read_registers(
        self,
        unit_id: int,
        register: int,
        count: int = 1,
        function_code: int = 3,
    ) -> list[int] | None:
        """Read `count` 16-bit registers from `unit_id`, or return None/raise on failure."""


@dataclass(frozen=True, slots=True)
class TagConfig:
    """Configuration for a single polled PLC register tag."""

    name: str
    unit_id: int
    register: int
    count: int = 1
    function_code: int = 3
    scale: float = 1.0
    offset: float = 0.0
    unit: str = ""
    deadband_pct: float = 0.0
    deadband_abs: float = 0.0
    heartbeat_seconds: float = 60.0
    stale_after_seconds: float = 15.0
    node_role: str = "satellite"


@dataclass
class _TagState:
    last_published_value: float | None = None
    last_published_ts: float | None = None
    last_good_value: float | None = None
    last_good_raw: list[int] | None = None
    last_good_ts: float | None = None
    last_quality: SignalQuality | None = None


@dataclass(frozen=True, slots=True)
class PollCycleSummary:
    """Metrics returned from a single edge polling and flush cycle."""

    polled: int
    enqueued: int
    suppressed_deadband: int
    flushed: int
    pending: int
    quality_counts: dict[str, int]


class EdgeGatewayCollector:
    """Polls multi-unit Modbus PLCs, applies deadband/quality logic, and buffers to SQLite."""

    def __init__(
        self,
        gateway_id: str,
        readers: ModbusReader | Mapping[int, ModbusReader],
        tags: Sequence[TagConfig],
        buffer: StoreAndForwardBuffer,
        publisher: Publisher,
        topic_prefix: str = "iiot",
        batch_size: int = 50,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.gateway_id = gateway_id
        self._readers = readers
        self.tags = list(tags)
        self.buffer = buffer
        self.publisher = publisher
        self.topic_prefix = topic_prefix.strip("/")
        self.batch_size = max(1, batch_size)
        self._clock = clock or time.monotonic
        self._states: dict[tuple[int, str], _TagState] = {}

    def _resolve_reader(self, unit_id: int) -> ModbusReader:
        if isinstance(self._readers, ModbusReader):
            return self._readers
        if unit_id in self._readers:
            return self._readers[unit_id]
        raise KeyError(f"No ModbusReader configured for unit_id={unit_id}")

    def _exceeds_deadband(self, tag: TagConfig, current: float, previous: float | None) -> bool:
        if previous is None:
            return True

        diff = abs(current - previous)
        if tag.deadband_abs > 0.0 and diff >= tag.deadband_abs:
            return True

        if tag.deadband_pct > 0.0:
            if previous == 0.0:
                if tag.deadband_abs == 0.0 and current != 0.0:
                    return True
            elif (diff / abs(previous)) * 100.0 >= tag.deadband_pct:
                return True

        if tag.deadband_abs <= 0.0 and tag.deadband_pct <= 0.0:
            return current != previous

        return False

    def _should_publish(
        self,
        tag: TagConfig,
        state: _TagState,
        quality: SignalQuality,
        value: float | None,
        now: float,
    ) -> bool:
        if state.last_published_ts is None:
            return True
        if quality != state.last_quality:
            return True
        if (now - state.last_published_ts) >= tag.heartbeat_seconds:
            return True
        if quality == SignalQuality.GOOD and value is not None:
            return self._exceeds_deadband(tag, value, state.last_published_value)
        return False

    def poll_once(self) -> PollCycleSummary:
        """Poll all configured tags once, buffer qualifying events, and flush FIFO batches."""
        now = self._clock()
        enqueued = 0
        suppressed = 0
        quality_counts: dict[str, int] = {
            SignalQuality.GOOD.value: 0,
            SignalQuality.STALE.value: 0,
            SignalQuality.BAD.value: 0,
        }

        for tag in self.tags:
            key = (tag.unit_id, tag.name)
            state = self._states.setdefault(key, _TagState())

            raw_regs: list[int] | None = None
            try:
                reader = self._resolve_reader(tag.unit_id)
                raw_regs = reader.read_registers(
                    unit_id=tag.unit_id,
                    register=tag.register,
                    count=tag.count,
                    function_code=tag.function_code,
                )
            except Exception:
                raw_regs = None

            if raw_regs is not None and len(raw_regs) > 0:
                value = round(raw_regs[0] * tag.scale + tag.offset, 6)
                quality = SignalQuality.GOOD
                state.last_good_value = value
                state.last_good_raw = list(raw_regs)
                state.last_good_ts = now
            else:
                if (
                    state.last_good_ts is not None
                    and (now - state.last_good_ts) <= tag.stale_after_seconds
                ):
                    quality = SignalQuality.STALE
                    value = state.last_good_value
                    raw_regs = state.last_good_raw
                else:
                    quality = SignalQuality.BAD
                    value = None
                    raw_regs = None

            quality_counts[quality.value] += 1

            if self._should_publish(tag, state, quality, value, now):
                topic = f"{self.topic_prefix}/{self.gateway_id}/unit_{tag.unit_id}/{tag.name}"
                payload: dict[str, Any] = {
                    "gateway_id": self.gateway_id,
                    "unit_id": tag.unit_id,
                    "node_role": tag.node_role,
                    "tag": tag.name,
                    "value": value,
                    "raw_registers": raw_regs,
                    "unit": tag.unit,
                    "quality": quality.value,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                self.buffer.enqueue(topic, payload)
                enqueued += 1

                state.last_published_ts = now
                state.last_quality = quality
                if value is not None:
                    state.last_published_value = value
            else:
                suppressed += 1

        flushed = self.flush(batch_size=self.batch_size)
        return PollCycleSummary(
            polled=len(self.tags),
            enqueued=enqueued,
            suppressed_deadband=suppressed,
            flushed=flushed,
            pending=self.buffer.pending_count(),
            quality_counts=quality_counts,
        )

    def flush(self, batch_size: int | None = None) -> int:
        """Drain buffered messages in strict FIFO order while publisher stays online."""
        limit = batch_size if batch_size is not None else self.batch_size
        total_flushed = 0

        if not self.publisher.is_connected():
            return 0

        while True:
            batch = self.buffer.peek_batch(limit=limit)
            if not batch:
                break

            acked_ids: list[int] = []
            stopped_on_failure = False
            for msg in batch:
                if self.publisher.publish(msg.topic, msg.payload):
                    acked_ids.append(msg.id)
                else:
                    stopped_on_failure = True
                    break

            if acked_ids:
                total_flushed += self.buffer.ack_batch(acked_ids)

            if stopped_on_failure or len(batch) < limit:
                break

        return total_flushed
