"""Publisher abstraction and concrete MQTT / in-memory implementations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True, slots=True)
class PublishedRecord:
    """Represents a successfully delivered telemetry message."""

    topic: str
    payload: str
    published_at: str


class Publisher(ABC):
    """Abstract interface for outbound edge telemetry publishers."""

    @abstractmethod
    def publish(self, topic: str, payload: str) -> bool:
        """Publish a payload to `topic`. Returns True if broker accepted it."""

    @abstractmethod
    def is_connected(self) -> bool:
        """Return True when the transport currently has an active broker link."""


class InMemoryPublisher(Publisher):
    """Deterministic in-memory publisher supporting outage/recovery simulation."""

    def __init__(self, online: bool = True) -> None:
        self.online = online
        self.published: list[PublishedRecord] = []
        self.failed_attempts: int = 0

    def is_connected(self) -> bool:
        return self.online

    def publish(self, topic: str, payload: str) -> bool:
        if not self.online:
            self.failed_attempts += 1
            return False

        self.published.append(
            PublishedRecord(
                topic=topic,
                payload=payload,
                published_at=datetime.now(timezone.utc).isoformat(),
            )
        )
        return True


class PahoMqttPublisher(Publisher):
    """Live MQTT publisher using lazy-imported `paho.mqtt.client`.

    Core gateway modules do not import `paho` at module load time, allowing
    offline tests, store-and-forward verification, and PCAP diagnostics to run
    using only the Python 3.11 standard library.
    """

    def __init__(
        self,
        host: str = "localhost",
        port: int = 1883,
        client_id: str = "iiot-edge-gateway",
        qos: int = 1,
        retain: bool = False,
        keepalive: int = 60,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.client_id = client_id
        self.qos = qos
        self.retain = retain
        self.keepalive = keepalive
        self.username = username
        self.password = password
        self._client: Any = None
        self._connected = False

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client

        try:
            import paho.mqtt.client as mqtt  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "paho-mqtt is required for live MQTT publishing. "
                "Install it with: pip install -r requirements-mqtt.txt"
            ) from exc

        callback_api = getattr(mqtt, "CallbackAPIVersion", None)
        if callback_api is not None:
            client = mqtt.Client(
                callback_api_version=callback_api.VERSION2,
                client_id=self.client_id,
            )
        else:
            client = mqtt.Client(client_id=self.client_id)

        if self.username is not None:
            client.username_pw_set(self.username, self.password)

        def on_connect(_client: Any, _userdata: Any, _flags: Any, reason_code: Any, *_args: Any) -> None:
            self._connected = str(reason_code) in ("0", "Success") or reason_code == 0

        def on_disconnect(_client: Any, _userdata: Any, *_args: Any) -> None:
            self._connected = False

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        self._client = client
        return self._client

    def connect(self) -> None:
        """Connect to the configured MQTT broker and start the network loop."""
        client = self._ensure_client()
        client.connect(self.host, self.port, keepalive=self.keepalive)
        client.loop_start()

    def disconnect(self) -> None:
        """Stop the network loop and cleanly disconnect from the MQTT broker."""
        if self._client is not None:
            self._client.loop_stop()
            self._client.disconnect()
            self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def publish(self, topic: str, payload: str) -> bool:
        if self._client is None or not self._connected:
            return False
        info = self._client.publish(topic, payload=payload, qos=self.qos, retain=self.retain)
        return getattr(info, "rc", 1) == 0
