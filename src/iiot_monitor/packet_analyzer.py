"""Pure-Python PCAP parser and Modbus TCP protocol diagnostic analyzer."""

from __future__ import annotations

import json
import socket
import struct
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# PCAP magic bytes on disk -> (struct_endian, timestamp_unit_seconds, label)
_PCAP_MAGICS: dict[bytes, tuple[str, float, str]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6, "little-endian-us"),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6, "big-endian-us"),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9, "little-endian-ns"),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9, "big-endian-ns"),
}

LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN_8021Q = 0x8100
ETHERTYPE_VLAN_8021AD = 0x88A8
IP_PROTO_TCP = 6
MODBUS_PROTOCOL_ID = 0

MODBUS_FUNCTION_CODES: dict[int, str] = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x17: "Read/Write Multiple Registers",
}

MODBUS_EXCEPTION_CODES: dict[int, str] = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Slave Device Failure",
    0x05: "Acknowledge",
    0x06: "Slave Device Busy",
    0x07: "Negative Acknowledge",
    0x08: "Memory Parity Error",
    0x0A: "Gateway Path Unavailable",
    0x0B: "Gateway Target Device Failed to Respond",
}


@dataclass(frozen=True, slots=True)
class LatencyStats:
    """Round-trip time statistics in milliseconds for matched transactions."""

    count: int
    min_ms: float | None
    avg_ms: float | None
    p50_ms: float | None
    p95_ms: float | None
    max_ms: float | None


@dataclass(frozen=True, slots=True)
class ModbusExceptionEvent:
    """Captured Modbus exception response matched to its originating request."""

    transaction_id: int
    unit_id: int
    function_code: int
    function_name: str
    exception_code: int
    exception_name: str
    client: str
    server: str
    rtt_ms: float


@dataclass(frozen=True, slots=True)
class ModbusTimeoutEvent:
    """Modbus request with no matching response before capture ended."""

    transaction_id: int
    unit_id: int
    function_code: int
    function_name: str
    client: str
    server: str
    request_timestamp_s: float


@dataclass(frozen=True, slots=True)
class SlowTransactionEvent:
    """Matched Modbus transaction exceeding the configured RTT threshold."""

    transaction_id: int
    unit_id: int
    function_code: int
    function_name: str
    client: str
    server: str
    rtt_ms: float


@dataclass(frozen=True, slots=True)
class UnitDiagnosticSummary:
    """Per-Modbus Unit ID health and latency summary."""

    unit_id: int
    requests: int
    responses: int
    exceptions: int
    timeouts: int
    avg_rtt_ms: float | None
    max_rtt_ms: float | None


@dataclass(frozen=True, slots=True)
class PcapDiagnosticReport:
    """Complete diagnostic summary produced from a Modbus TCP PCAP capture."""

    pcap_path: str
    pcap_format: str
    total_frames: int
    vlan_frames: int
    modbus_requests: int
    modbus_responses: int
    matched_transactions: int
    normal_responses: int
    exception_responses: int
    unanswered_timeouts: int
    orphan_responses: int
    slow_threshold_ms: float
    latency_ms: LatencyStats
    function_code_counts: dict[str, int]
    exception_code_counts: dict[str, int]
    exceptions: list[ModbusExceptionEvent]
    timeouts: list[ModbusTimeoutEvent]
    slow_transactions: list[SlowTransactionEvent]
    per_unit_summary: list[UnitDiagnosticSummary]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the diagnostic report to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _PendingRequest:
    timestamp: float
    unit_id: int
    transaction_id: int
    function_code: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int


def _percentile(sorted_values: list[float], pct: float) -> float | None:
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (pct / 100.0) * (len(sorted_values) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = pos - lo
    return sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo])


def _compute_latency_stats(rtts: list[float]) -> LatencyStats:
    if not rtts:
        return LatencyStats(
            count=0,
            min_ms=None,
            avg_ms=None,
            p50_ms=None,
            p95_ms=None,
            max_ms=None,
        )
    ordered = sorted(rtts)
    return LatencyStats(
        count=len(ordered),
        min_ms=round(ordered[0], 3),
        avg_ms=round(sum(ordered) / len(ordered), 3),
        p50_ms=round(_percentile(ordered, 50.0) or 0.0, 3),
        p95_ms=round(_percentile(ordered, 95.0) or 0.0, 3),
        max_ms=round(ordered[-1], 3),
    )


def _extract_tcp_payload(frame: bytes) -> tuple[str, int, str, int, bytes, bool] | None:
    """Parse Ethernet II (+ optional 802.1Q VLAN) -> IPv4 -> TCP payload."""
    if len(frame) < 14:
        return None

    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    has_vlan = False

    while ethertype in (ETHERTYPE_VLAN_8021Q, ETHERTYPE_VLAN_8021AD):
        if offset + 4 > len(frame):
            return None
        has_vlan = True
        ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        offset += 4

    if ethertype != ETHERTYPE_IPV4:
        return None

    if offset + 20 > len(frame):
        return None

    ver_ihl = frame[offset]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or offset + ihl > len(frame):
        return None

    ip_total_len = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
    protocol = frame[offset + 9]
    if protocol != IP_PROTO_TCP or ip_total_len < ihl:
        return None

    ip_end = min(len(frame), offset + ip_total_len)
    src_ip = socket.inet_ntoa(frame[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(frame[offset + 16 : offset + 20])

    tcp_offset = offset + ihl
    if tcp_offset + 20 > ip_end:
        return None

    src_port, dst_port, _seq, _ack, offset_flags = struct.unpack(
        "!HHIIH", frame[tcp_offset : tcp_offset + 14]
    )
    tcp_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
    if tcp_hdr_len < 20 or tcp_offset + tcp_hdr_len > ip_end:
        return None

    payload = frame[tcp_offset + tcp_hdr_len : ip_end]
    return src_ip, src_port, dst_ip, dst_port, payload, has_vlan


def _iter_modbus_adus(payload: bytes) -> list[tuple[int, int, bytes]]:
    """Extract one or more Modbus TCP (transaction_id, unit_id, pdu) tuples from TCP bytes."""
    adus: list[tuple[int, int, bytes]] = []
    pos = 0
    while pos + 7 <= len(payload):
        tx_id, proto_id, mbap_len, unit_id = struct.unpack("!HHHB", payload[pos : pos + 7])
        if proto_id != MODBUS_PROTOCOL_ID or mbap_len < 2:
            break
        adu_end = pos + 6 + mbap_len
        if adu_end > len(payload):
            break
        pdu = payload[pos + 7 : adu_end]
        if pdu:
            adus.append((tx_id, unit_id, pdu))
        pos = adu_end
    return adus


def analyze_pcap(
    pcap_path: str | Path,
    modbus_ports: tuple[int, ...] = (502,),
    slow_threshold_ms: float = 100.0,
) -> PcapDiagnosticReport:
    """Parse a binary PCAP file and compute Modbus TCP diagnostics."""
    path = Path(pcap_path)
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"File '{path}' is too small to be a valid PCAP capture.")

    magic = data[:4]
    if magic not in _PCAP_MAGICS:
        raise ValueError(f"Unsupported PCAP magic header: 0x{magic.hex()}")

    endian, ts_scale, format_label = _PCAP_MAGICS[magic]
    _magic_val, _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack(
        f"{endian}IHHIIII", data[:24]
    )
    if linktype != LINKTYPE_ETHERNET:
        raise ValueError(
            f"Unsupported PCAP linktype={linktype}; expected Ethernet ({LINKTYPE_ETHERNET})."
        )

    pending: dict[tuple[str, int, str, int, int, int], deque[_PendingRequest]] = defaultdict(
        deque
    )
    all_rtts: list[float] = []
    unit_rtts: dict[int, list[float]] = defaultdict(list)
    unit_req_counts: dict[int, int] = defaultdict(int)
    unit_resp_counts: dict[int, int] = defaultdict(int)
    unit_exc_counts: dict[int, int] = defaultdict(int)
    fc_counts: dict[str, int] = defaultdict(int)
    exc_code_counts: dict[str, int] = defaultdict(int)
    exceptions: list[ModbusExceptionEvent] = []
    slow_transactions: list[SlowTransactionEvent] = []

    total_frames = 0
    vlan_frames = 0
    modbus_requests = 0
    modbus_responses = 0
    matched_transactions = 0
    normal_responses = 0
    exception_responses = 0
    orphan_responses = 0

    cursor = 24
    pkt_hdr_struct = struct.Struct(f"{endian}IIII")

    while cursor + pkt_hdr_struct.size <= len(data):
        ts_sec, ts_subsec, incl_len, _orig_len = pkt_hdr_struct.unpack_from(data, cursor)
        cursor += pkt_hdr_struct.size
        if cursor + incl_len > len(data):
            break
        frame = data[cursor : cursor + incl_len]
        cursor += incl_len
        total_frames += 1

        parsed = _extract_tcp_payload(frame)
        if parsed is None:
            continue

        src_ip, src_port, dst_ip, dst_port, tcp_payload, has_vlan = parsed
        if has_vlan:
            vlan_frames += 1
        if len(tcp_payload) < 8:
            continue

        timestamp = ts_sec + (ts_subsec * ts_scale)
        adus = _iter_modbus_adus(tcp_payload)
        if not adus:
            continue

        for tx_id, unit_id, pdu in adus:
            fc_raw = pdu[0]
            if dst_port in modbus_ports:
                modbus_requests += 1
                unit_req_counts[unit_id] += 1
                fc_label = f"0x{fc_raw:02X} ({MODBUS_FUNCTION_CODES.get(fc_raw, 'Unknown')})"
                fc_counts[fc_label] += 1

                key = (src_ip, src_port, dst_ip, dst_port, unit_id, tx_id)
                pending[key].append(
                    _PendingRequest(
                        timestamp=timestamp,
                        unit_id=unit_id,
                        transaction_id=tx_id,
                        function_code=fc_raw,
                        client_ip=src_ip,
                        client_port=src_port,
                        server_ip=dst_ip,
                        server_port=dst_port,
                    )
                )
            elif src_port in modbus_ports:
                modbus_responses += 1
                unit_resp_counts[unit_id] += 1

                key = (dst_ip, dst_port, src_ip, src_port, unit_id, tx_id)
                queue = pending.get(key)
                if not queue:
                    orphan_responses += 1
                    continue

                req = queue.popleft()
                matched_transactions += 1
                rtt_ms = max(0.0, (timestamp - req.timestamp) * 1000.0)
                all_rtts.append(rtt_ms)
                unit_rtts[unit_id].append(rtt_ms)

                is_exception = bool(fc_raw & 0x80)
                base_fc = fc_raw & 0x7F
                fc_name = MODBUS_FUNCTION_CODES.get(base_fc, f"FC 0x{base_fc:02X}")

                if is_exception:
                    exception_responses += 1
                    unit_exc_counts[unit_id] += 1
                    exc_code = pdu[1] if len(pdu) >= 2 else 0
                    exc_name = MODBUS_EXCEPTION_CODES.get(
                        exc_code, f"Unknown Exception (0x{exc_code:02X})"
                    )
                    exc_label = f"0x{exc_code:02X} ({exc_name})"
                    exc_code_counts[exc_label] += 1
                    exceptions.append(
                        ModbusExceptionEvent(
                            transaction_id=tx_id,
                            unit_id=unit_id,
                            function_code=base_fc,
                            function_name=fc_name,
                            exception_code=exc_code,
                            exception_name=exc_name,
                            client=f"{dst_ip}:{dst_port}",
                            server=f"{src_ip}:{src_port}",
                            rtt_ms=round(rtt_ms, 3),
                        )
                    )
                else:
                    normal_responses += 1

                if rtt_ms >= slow_threshold_ms:
                    slow_transactions.append(
                        SlowTransactionEvent(
                            transaction_id=tx_id,
                            unit_id=unit_id,
                            function_code=base_fc,
                            function_name=fc_name,
                            client=f"{dst_ip}:{dst_port}",
                            server=f"{src_ip}:{src_port}",
                            rtt_ms=round(rtt_ms, 3),
                        )
                    )

    timeouts: list[ModbusTimeoutEvent] = []
    unit_timeout_counts: dict[int, int] = defaultdict(int)
    for queue in pending.values():
        while queue:
            req = queue.popleft()
            unit_timeout_counts[req.unit_id] += 1
            fc_name = MODBUS_FUNCTION_CODES.get(
                req.function_code, f"FC 0x{req.function_code:02X}"
            )
            timeouts.append(
                ModbusTimeoutEvent(
                    transaction_id=req.transaction_id,
                    unit_id=req.unit_id,
                    function_code=req.function_code,
                    function_name=fc_name,
                    client=f"{req.client_ip}:{req.client_port}",
                    server=f"{req.server_ip}:{req.server_port}",
                    request_timestamp_s=round(req.timestamp, 6),
                )
            )
    timeouts.sort(key=lambda t: (t.request_timestamp_s, t.unit_id, t.transaction_id))

    all_units = sorted(set(unit_req_counts) | set(unit_resp_counts))
    per_unit_summary: list[UnitDiagnosticSummary] = []
    for uid in all_units:
        rtts = unit_rtts.get(uid, [])
        per_unit_summary.append(
            UnitDiagnosticSummary(
                unit_id=uid,
                requests=unit_req_counts.get(uid, 0),
                responses=unit_resp_counts.get(uid, 0),
                exceptions=unit_exc_counts.get(uid, 0),
                timeouts=unit_timeout_counts.get(uid, 0),
                avg_rtt_ms=round(sum(rtts) / len(rtts), 3) if rtts else None,
                max_rtt_ms=round(max(rtts), 3) if rtts else None,
            )
        )

    return PcapDiagnosticReport(
        pcap_path=str(path),
        pcap_format=format_label,
        total_frames=total_frames,
        vlan_frames=vlan_frames,
        modbus_requests=modbus_requests,
        modbus_responses=modbus_responses,
        matched_transactions=matched_transactions,
        normal_responses=normal_responses,
        exception_responses=exception_responses,
        unanswered_timeouts=len(timeouts),
        orphan_responses=orphan_responses,
        slow_threshold_ms=slow_threshold_ms,
        latency_ms=_compute_latency_stats(all_rtts),
        function_code_counts=dict(sorted(fc_counts.items())),
        exception_code_counts=dict(sorted(exc_code_counts.items())),
        exceptions=exceptions,
        timeouts=timeouts,
        slow_transactions=slow_transactions,
        per_unit_summary=per_unit_summary,
    )


def render_json(report: PcapDiagnosticReport, indent: int = 2) -> str:
    """Render a `PcapDiagnosticReport` as formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent)


def render_markdown(report: PcapDiagnosticReport) -> str:
    """Render a `PcapDiagnosticReport` as a structured Markdown engineering report."""
    lat = report.latency_ms

    def _fmt(val: float | None) -> str:
        return f"{val:.3f} ms" if val is not None else "N/A"

    lines: list[str] = [
        "# Modbus TCP PCAP Diagnostic Report",
        "",
        f"- **Capture File:** `{report.pcap_path}`",
        f"- **PCAP Format:** `{report.pcap_format}`",
        f"- **Total Ethernet Frames:** {report.total_frames} (802.1Q VLAN tagged: {report.vlan_frames})",
        "",
        "## Traffic & Health Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Modbus Requests | {report.modbus_requests} |",
        f"| Modbus Responses | {report.modbus_responses} |",
        f"| Matched Transactions | {report.matched_transactions} |",
        f"| Normal Responses | {report.normal_responses} |",
        f"| Exception Responses | {report.exception_responses} |",
        f"| Unanswered Requests (Timeouts) | {report.unanswered_timeouts} |",
        f"| Orphan Responses | {report.orphan_responses} |",
        "",
        "## Round-Trip Latency (RTT)",
        "",
        "| Min | Avg | P50 | P95 | Max |",
        "| ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {_fmt(lat.min_ms)} | {_fmt(lat.avg_ms)} | {_fmt(lat.p50_ms)} "
            f"| {_fmt(lat.p95_ms)} | {_fmt(lat.max_ms)} |"
        ),
        "",
        "## Per-Unit Summary",
        "",
        "| Unit ID | Requests | Responses | Exceptions | Timeouts | Avg RTT | Max RTT |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for unit in report.per_unit_summary:
        lines.append(
            f"| {unit.unit_id} | {unit.requests} | {unit.responses} | "
            f"{unit.exceptions} | {unit.timeouts} | {_fmt(unit.avg_rtt_ms)} | {_fmt(unit.max_rtt_ms)} |"
        )

    lines.extend(["", "## Function Code Distribution", ""])
    if report.function_code_counts:
        lines.append("| Function Code | Requests |")
        lines.append("| --- | ---: |")
        for fc_label, count in report.function_code_counts.items():
            lines.append(f"| {fc_label} | {count} |")
    else:
        lines.append("_No Modbus requests detected._")

    lines.extend(["", "## Modbus Exceptions", ""])
    if report.exceptions:
        lines.append("| Tx ID | Unit | Function | Exception | Client -> Server | RTT |")
        lines.append("| ---: | ---: | --- | --- | --- | ---: |")
        for exc in report.exceptions:
            lines.append(
                f"| {exc.transaction_id} | {exc.unit_id} | 0x{exc.function_code:02X} ({exc.function_name}) "
                f"| 0x{exc.exception_code:02X} ({exc.exception_name}) | {exc.client} -> {exc.server} | {exc.rtt_ms:.3f} ms |"
            )
    else:
        lines.append("_No Modbus exception responses detected._")

    lines.extend(["", "## Unanswered Requests (Timeouts)", ""])
    if report.timeouts:
        lines.append("| Tx ID | Unit | Function | Client -> Server | Request Timestamp |")
        lines.append("| ---: | ---: | --- | --- | ---: |")
        for tout in report.timeouts:
            lines.append(
                f"| {tout.transaction_id} | {tout.unit_id} | 0x{tout.function_code:02X} ({tout.function_name}) "
                f"| {tout.client} -> {tout.server} | {tout.request_timestamp_s:.6f} s |"
            )
    else:
        lines.append("_No unanswered requests detected._")

    lines.extend(
        ["", f"## Slow Transactions (>= {report.slow_threshold_ms:.1f} ms)", ""]
    )
    if report.slow_transactions:
        lines.append("| Tx ID | Unit | Function | Client -> Server | RTT |")
        lines.append("| ---: | ---: | --- | --- | ---: |")
        for slow in report.slow_transactions:
            lines.append(
                f"| {slow.transaction_id} | {slow.unit_id} | 0x{slow.function_code:02X} ({slow.function_name}) "
                f"| {slow.client} -> {slow.server} | {slow.rtt_ms:.3f} ms |"
            )
    else:
        lines.append("_No slow transactions exceeded threshold._")

    return "\n".join(lines) + "\n"
