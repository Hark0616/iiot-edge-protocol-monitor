# IIoT Edge Protocol Monitor

[![CI](https://github.com/Hark0616/iiot-edge-protocol-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Hark0616/iiot-edge-protocol-monitor/actions/workflows/ci.yml)

**Multi-PLC Modbus-to-MQTT Edge Telemetry Gateway with SQLite Store-and-Forward Buffering & Pure-Python Modbus TCP PCAP Diagnostic Analyzer.**

Designed for industrial OT/IIoT deployments where intermittent WAN/broker connectivity and fieldbus anomalies (slave exceptions, high polling latency, silent timeouts) must be handled deterministically without external C extensions or heavyweight packet capture libraries.

---

## Key Capabilities

1. **Multi-Unit Edge Gateway Collector (`collector.py`)**
   - Polls pluggable `ModbusReader` transports across master/satellite multi-unit PLC topologies (`unit_id` 1..N).
   - **Deadband & Heartbeat Filtering:** Suppresses noise via configurable percentage (`deadband_pct`) and absolute (`deadband_abs`) thresholds while enforcing periodic heartbeat emissions (`heartbeat_seconds`).
   - **Signal Quality Tagging:** Classifies telemetry points as `GOOD`, `STALE` (holding last-known-good value within `stale_after_seconds`), or `BAD` on sustained read failures. Quality state transitions bypass deadband suppression immediately.

2. **SQLite Store-and-Forward Ring Buffer (`buffer.py`)**
   - Persists outbound MQTT payloads in WAL-mode SQLite (`StoreAndForwardBuffer`) so telemetry survives MQTT broker outages or gateway restarts without message loss or out-of-order delivery.
   - Strict FIFO batch peeking (`peek_batch`) and prefix acknowledgement (`ack_batch`) ensure partial transport failures never skip or reorder messages.
   - Automatic max-retention pruning (`max_messages`) prevents unbounded disk growth on constrained edge hardware.

3. **Zero-Dependency Publisher Abstraction (`publisher.py`)**
   - Core package uses only the **Python 3.11 standard library** (`sqlite3`, `struct`, `json`, `dataclasses`, `unittest`, `argparse`, `datetime`).
   - `InMemoryPublisher` supports deterministic offline/recovery simulation via an `online` flag.
   - `PahoMqttPublisher` lazy-imports `paho-mqtt` (`requirements-mqtt.txt`) only when connecting to a live broker.

4. **Pure-Python Modbus TCP PCAP Diagnostic Analyzer (`packet_analyzer.py`)**
   - Binary PCAP parser supporting little-endian and big-endian headers at both microsecond and nanosecond timestamp resolution (`0xa1b2c3d4`, `0xd4c3b2a1`, `0xa1b23c4d`, `0x4d3cb2a1`).
   - Full protocol dissection: **Ethernet II** (including **802.1Q / 802.1ad VLAN** tags) -> **IPv4** -> **TCP** -> **Modbus TCP (MBAP + PDU)**.
   - Correlates requests and responses by `(client_ip, client_port, server_ip, server_port, unit_id, transaction_id)`.
   - Detects Modbus exception responses (`fc & 0x80`, codes `0x01..0x0B`), unanswered requests (timeouts), slow transactions, and computes `min / avg / p50 / p95 / max` round-trip latency in milliseconds.
   - Exports structured **Markdown** and **JSON** diagnostic reports.

---

## Architecture & Dataflow

```mermaid
flowchart LR
    subgraph OT["OT Field Layer (Master / Satellite PLCs)"]
        U1["Unit 1 (Master PLC)"]
        U2["Unit 2..N (Satellite PLCs)"]
    end

    subgraph Edge["IIoT Edge Gateway (Python 3.11 Stdlib)"]
        COL["EdgeGatewayCollector\nDeadband + Heartbeat + Quality (GOOD/STALE/BAD)"]
        BUF[("StoreAndForwardBuffer\nSQLite WAL FIFO Ring")]
        PUB["Publisher\nInMemory / PahoMqttPublisher"]
        PCAP["PCAP Diagnostic Analyzer\nEth II / 802.1Q -> IPv4 -> TCP -> MBAP/PDU"]
    end

    subgraph IT["IT / Diagnostics"]
        MQTT["MQTT Broker (Mosquitto)"]
        RPT["Diagnostic Reports\nMarkdown & JSON"]
    end

    U1 --> COL
    U2 --> COL
    COL -->|"enqueue(topic, payload)"| BUF
    BUF -->|"peek_batch() / ack_batch()"| PUB
    PUB -->|"FIFO Flush on Recovery"| MQTT
    OT -.->|"Wire Capture (.pcap)"| PCAP
    PCAP --> RPT
```

---

## Repository Structure

```text
iiot-edge-protocol-monitor/
├── .github/workflows/ci.yml
├── src/iiot_monitor/
│   ├── __init__.py
│   ├── buffer.py            # SQLite store-and-forward FIFO ring buffer
│   ├── collector.py         # Multi-unit polling, deadband, heartbeat, GOOD/STALE/BAD quality
│   ├── publisher.py         # Publisher ABC, InMemoryPublisher, lazy PahoMqttPublisher
│   ├── packet_analyzer.py   # Pure-Python PCAP -> Ethernet/VLAN/IPv4/TCP/Modbus TCP analyzer
│   ├── sample_pcap.py       # Deterministic Modbus TCP PCAP generator
│   └── cli.py               # CLI: generate-sample & analyze
├── tests/
│   └── test_iiot_monitor.py # unittest & pytest compatible suite
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── requirements-mqtt.txt
└── LICENSE
```

---

## Quickstart & Local Testing

### Prerequisites
- Python **3.11+** (core runtime and `unittest` suite require **zero** third-party packages)
- Optional: `pytest>=8.0` (`requirements.txt`) for CI/local pytest runner
- Optional: `paho-mqtt>=2.0` (`requirements-mqtt.txt`) for live MQTT broker publishing

### Run Unit Tests

Using Python standard library `unittest`:
```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Using `pytest`:
```bash
pip install -r requirements.txt
PYTHONPATH=src pytest -v
```

---

## CLI PCAP Diagnostics Walkthrough

### 1. Generate a Deterministic Sample Capture
Creates a binary `.pcap` file containing normal FC03/FC04 polls (including 802.1Q VLAN-tagged frames), a slow response (`182.5 ms`), Modbus exceptions (`0x02 Illegal Data Address`, `0x04 Slave Device Failure`), and an unanswered request (timeout):

```bash
PYTHONPATH=src python -m iiot_monitor.cli generate-sample --out sample_modbus.pcap
```

### 2. Analyze the Capture (Markdown or JSON)

```bash
PYTHONPATH=src python -m iiot_monitor.cli analyze --pcap sample_modbus.pcap --format markdown
```

#### Sample Diagnostic Output

```markdown
# Modbus TCP PCAP Diagnostic Report

- **Capture File:** `sample_modbus.pcap`
- **PCAP Format:** `little-endian-us`
- **Total Ethernet Frames:** 15 (802.1Q VLAN tagged: 2)

## Traffic & Health Summary

| Metric | Value |
| --- | ---: |
| Modbus Requests | 8 |
| Modbus Responses | 7 |
| Matched Transactions | 7 |
| Normal Responses | 5 |
| Exception Responses | 2 |
| Unanswered Requests (Timeouts) | 1 |
| Orphan Responses | 0 |

## Round-Trip Latency (RTT)

| Min | Avg | P50 | P95 | Max |
| ---: | ---: | ---: | ---: | ---: |
| 3.400 ms | 31.243 ms | 6.100 ms | 130.510 ms | 182.500 ms |

## Per-Unit Summary

| Unit ID | Requests | Responses | Exceptions | Timeouts | Avg RTT | Max RTT |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 3 | 3 | 1 | 0 | 4.467 ms | 5.800 ms |
| 2 | 2 | 2 | 0 | 0 | 95.000 ms | 182.500 ms |
| 3 | 2 | 2 | 1 | 0 | 7.650 ms | 9.200 ms |
| 4 | 1 | 0 | 0 | 1 | N/A | N/A |

## Function Code Distribution

| Function Code | Requests |
| --- | ---: |
| 0x03 (Read Holding Registers) | 5 |
| 0x04 (Read Input Registers) | 3 |

## Modbus Exceptions

| Tx ID | Unit | Function | Exception | Client -> Server | RTT |
| ---: | ---: | --- | --- | --- | ---: |
| 6 | 1 | 0x03 (Read Holding Registers) | 0x02 (Illegal Data Address) | 10.10.20.15:51420 -> 10.10.20.50:502 | 3.400 ms |
| 7 | 3 | 0x04 (Read Input Registers) | 0x04 (Slave Device Failure) | 10.10.20.15:51420 -> 10.10.20.50:502 | 9.200 ms |

## Unanswered Requests (Timeouts)

| Tx ID | Unit | Function | Client -> Server | Request Timestamp |
| ---: | ---: | --- | --- | ---: |
| 8 | 4 | 0x03 (Read Holding Registers) | 10.10.20.15:51420 -> 10.10.20.50:502 | 1735689600.600000 s |

## Slow Transactions (>= 100.0 ms)

| Tx ID | Unit | Function | Client -> Server | RTT |
| ---: | ---: | --- | --- | ---: |
| 5 | 2 | 0x03 (Read Holding Registers) | 10.10.20.15:51420 -> 10.10.20.50:502 | 182.500 ms |
```

For machine-readable CI/alerting pipelines, export JSON instead:

```bash
PYTHONPATH=src python -m iiot_monitor.cli analyze --pcap sample_modbus.pcap --format json --out report.json
```

---

## Docker Compose Usage

Launch an Eclipse Mosquitto 2 broker alongside the edge monitor container:

```bash
docker compose up --build
```

To inspect an existing host capture file inside the container:

```bash
docker compose run --rm edge-diagnostics analyze --pcap /data/capture.pcap --format markdown
```

---

## License

MIT License — Copyright (c) 2026 Huber Ivan Fuentes. See [LICENSE](LICENSE).
