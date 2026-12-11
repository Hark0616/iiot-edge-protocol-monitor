"""Comprehensive unittest suite for iiot_monitor (compatible with unittest & pytest)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from iiot_monitor.buffer import StoreAndForwardBuffer
from iiot_monitor.cli import main as cli_main
from iiot_monitor.collector import EdgeGatewayCollector, ModbusReader, SignalQuality, TagConfig
from iiot_monitor.packet_analyzer import analyze_pcap, render_json, render_markdown
from iiot_monitor.publisher import InMemoryPublisher, PahoMqttPublisher
from iiot_monitor.sample_pcap import (
    build_modbus_tcp_frame,
    generate_sample_pcap,
    write_pcap_records,
)


class FakeModbusReader(ModbusReader):
    """Deterministic in-memory Modbus reader for multi-unit testing."""

    def __init__(self, register_map: dict[tuple[int, int], list[int] | Exception | None]) -> None:
        self.register_map = register_map

    def read_registers(
        self,
        unit_id: int,
        register: int,
        count: int = 1,
        function_code: int = 3,
    ) -> list[int] | None:
        value = self.register_map.get((unit_id, register))
        if isinstance(value, Exception):
            raise value
        if value is None:
            return None
        return list(value[:count])


class FakeClock:
    """Manual monotonic clock for deterministic heartbeat and stale/bad tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class TestStoreAndForwardBuffer(unittest.TestCase):
    """Tests for SQLite StoreAndForwardBuffer persistence and FIFO pruning."""

    def test_persistence_across_close_and_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "edge_buffer.db"

            buf1 = StoreAndForwardBuffer(db_path, max_messages=100)
            id1 = buf1.enqueue("iiot/gw-1/unit_1/temp", {"value": 24.5})
            id2 = buf1.enqueue("iiot/gw-1/unit_1/press", {"value": 6.2})
            self.assertEqual(buf1.pending_count(), 2)
            buf1.close()

            buf2 = StoreAndForwardBuffer(db_path, max_messages=100)
            try:
                self.assertEqual(buf2.pending_count(), 2)
                batch = buf2.peek_batch(limit=10)
                self.assertEqual([m.id for m in batch], [id1, id2])
                self.assertEqual(
                    [m.topic for m in batch],
                    ["iiot/gw-1/unit_1/temp", "iiot/gw-1/unit_1/press"],
                )
                acked = buf2.ack_batch([id1])
                self.assertEqual(acked, 1)
                self.assertEqual(buf2.pending_count(), 1)
                remaining = buf2.peek_batch(limit=10)
                self.assertEqual([m.id for m in remaining], [id2])
            finally:
                buf2.close()

    def test_max_retention_prunes_oldest_messages(self) -> None:
        with StoreAndForwardBuffer(":memory:", max_messages=3) as buf:
            for idx in range(1, 6):
                buf.enqueue(f"iiot/gw/tag_{idx}", {"seq": idx})

            self.assertEqual(buf.pending_count(), 3)
            batch = buf.peek_batch(limit=10)
            seqs = [json.loads(item.payload)["seq"] for item in batch]
            self.assertEqual(seqs, [3, 4, 5])


class TestEdgeGatewayCollector(unittest.TestCase):
    """Tests for deadband filtering, signal quality tags, topology, and outage recovery."""

    def test_deadband_filtering_and_heartbeat_interval(self) -> None:
        clock = FakeClock(100.0)
        reader = FakeModbusReader({(1, 0): [1000]})
        publisher = InMemoryPublisher(online=True)
        tags = [
            TagConfig(
                name="pressure_kpa",
                unit_id=1,
                register=0,
                scale=0.1,
                unit="kPa",
                deadband_pct=5.0,
                deadband_abs=2.0,
                heartbeat_seconds=30.0,
                node_role="master",
            )
        ]

        with StoreAndForwardBuffer(":memory:") as buf:
            collector = EdgeGatewayCollector("gw-01", reader, tags, buf, publisher, clock=clock)

            # Poll 1: initial read -> published (value=100.0)
            s1 = collector.poll_once()
            self.assertEqual(s1.enqueued, 1)
            self.assertEqual(s1.flushed, 1)

            # Poll 2: +1.0% / +1.0 abs (101.0) within deadband -> suppressed
            clock.advance(5.0)
            reader.register_map[(1, 0)] = [1010]
            s2 = collector.poll_once()
            self.assertEqual(s2.enqueued, 0)
            self.assertEqual(s2.suppressed_deadband, 1)

            # Poll 3: +2.0 abs (102.0) meets deadband_abs=2.0 -> published
            clock.advance(5.0)
            reader.register_map[(1, 0)] = [1020]
            s3 = collector.poll_once()
            self.assertEqual(s3.enqueued, 1)
            self.assertEqual(s3.flushed, 1)

            # Poll 4: unchanged value inside heartbeat -> suppressed
            clock.advance(10.0)
            s4 = collector.poll_once()
            self.assertEqual(s4.enqueued, 0)
            self.assertEqual(s4.suppressed_deadband, 1)

            # Poll 5: heartbeat elapsed (>= 30s since poll 3) -> forced publish
            clock.advance(20.0)
            s5 = collector.poll_once()
            self.assertEqual(s5.enqueued, 1)
            self.assertEqual(s5.flushed, 1)
            self.assertEqual(len(publisher.published), 3)

    def test_signal_quality_transitions_good_stale_bad_and_recovery(self) -> None:
        clock = FakeClock(500.0)
        reader = FakeModbusReader({(2, 10): [250]})
        publisher = InMemoryPublisher(online=True)
        tags = [
            TagConfig(
                name="motor_current_a",
                unit_id=2,
                register=10,
                scale=0.1,
                deadband_pct=50.0,  # large deadband to verify quality changes bypass it
                heartbeat_seconds=120.0,
                stale_after_seconds=10.0,
                node_role="satellite",
            )
        ]

        with StoreAndForwardBuffer(":memory:") as buf:
            collector = EdgeGatewayCollector("gw-02", reader, tags, buf, publisher, clock=clock)

            # 1. GOOD initial reading
            collector.poll_once()

            # 2. Read fails within stale_after_seconds -> STALE
            clock.advance(4.0)
            reader.register_map[(2, 10)] = TimeoutError("PLC timeout")
            collector.poll_once()

            # 3. Read still failing within stale window -> same quality, suppressed
            clock.advance(4.0)
            collector.poll_once()

            # 4. Read fails beyond stale_after_seconds -> BAD
            clock.advance(5.0)
            collector.poll_once()

            # 5. Read recovers -> GOOD
            clock.advance(2.0)
            reader.register_map[(2, 10)] = [251]
            collector.poll_once()

            qualities = [json.loads(r.payload)["quality"] for r in publisher.published]
            self.assertEqual(
                qualities,
                [
                    SignalQuality.GOOD.value,
                    SignalQuality.STALE.value,
                    SignalQuality.BAD.value,
                    SignalQuality.GOOD.value,
                ],
            )
            # STALE carries last known value; BAD carries None
            self.assertEqual(json.loads(publisher.published[1].payload)["value"], 25.0)
            self.assertIsNone(json.loads(publisher.published[2].payload)["value"])

    def test_multi_unit_topology_offline_outage_and_fifo_flush_recovery(self) -> None:
        clock = FakeClock(0.0)
        master_reader = FakeModbusReader({(1, 0): [100]})
        satellite_reader = FakeModbusReader({(2, 0): [200]})
        publisher = InMemoryPublisher(online=False)  # Broker starts offline

        tags = [
            TagConfig(name="master_flow", unit_id=1, register=0, node_role="master"),
            TagConfig(name="sat_level", unit_id=2, register=0, node_role="satellite"),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "outage.db"
            with StoreAndForwardBuffer(db_path) as buf:
                collector = EdgeGatewayCollector(
                    "gw-multi",
                    {1: master_reader, 2: satellite_reader},
                    tags,
                    buf,
                    publisher,
                    batch_size=2,
                    clock=clock,
                )

                # Poll 3 times while broker is offline (values changing each cycle)
                for step in range(3):
                    master_reader.register_map[(1, 0)] = [100 + step]
                    satellite_reader.register_map[(2, 0)] = [200 + step]
                    clock.advance(1.0)
                    summary = collector.poll_once()
                    self.assertEqual(summary.enqueued, 2)
                    self.assertEqual(summary.flushed, 0)

                self.assertEqual(buf.pending_count(), 6)
                self.assertEqual(len(publisher.published), 0)

                # Broker recovers -> flush drains all 6 buffered messages in strict FIFO order
                publisher.online = True
                flushed = collector.flush()
                self.assertEqual(flushed, 6)
                self.assertEqual(buf.pending_count(), 0)
                self.assertEqual(len(publisher.published), 6)

                decoded = [json.loads(rec.payload) for rec in publisher.published]
                self.assertEqual(
                    [(d["unit_id"], d["node_role"], d["value"]) for d in decoded],
                    [
                        (1, "master", 100.0),
                        (2, "satellite", 200.0),
                        (1, "master", 101.0),
                        (2, "satellite", 201.0),
                        (1, "master", 102.0),
                        (2, "satellite", 202.0),
                    ],
                )

    def test_paho_publisher_is_lazy_imported(self) -> None:
        pub = PahoMqttPublisher(host="127.0.0.1", port=1883)
        self.assertFalse(pub.is_connected())
        self.assertFalse(pub.publish("iiot/test", "{}"))

    def test_partial_batch_failure_preserves_fifo_order(self) -> None:
        class FlakyPublisher(InMemoryPublisher):
            def __init__(self, fail_on_call: int) -> None:
                super().__init__(online=True)
                self.calls = 0
                self.fail_on_call = fail_on_call

            def publish(self, topic: str, payload: str) -> bool:
                self.calls += 1
                if self.calls == self.fail_on_call:
                    self.online = False
                    return False
                return super().publish(topic, payload)

        with StoreAndForwardBuffer(":memory:") as buf:
            for idx in range(1, 5):
                buf.enqueue(f"iiot/gw/unit_1/tag_{idx}", {"seq": idx})

            pub = FlakyPublisher(fail_on_call=3)
            collector = EdgeGatewayCollector("gw-flaky", FakeModbusReader({}), [], buf, pub, batch_size=10)
            flushed_first = collector.flush()
            self.assertEqual(flushed_first, 2)
            self.assertEqual(buf.pending_count(), 2)

            # Recover and flush remainder
            pub.online = True
            flushed_second = collector.flush()
            self.assertEqual(flushed_second, 2)
            self.assertEqual(buf.pending_count(), 0)
            self.assertEqual([json.loads(r.payload)["seq"] for r in pub.published], [1, 2, 3, 4])


class TestModbusTcpPcapAnalyzer(unittest.TestCase):
    """Tests for PCAP generation, binary parsing, exception/timeout detection, and CLI."""

    def test_sample_pcap_diagnostics_exact_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "sample_modbus.pcap"
            generate_sample_pcap(pcap_path)
            report = analyze_pcap(pcap_path, slow_threshold_ms=100.0)

            self.assertEqual(report.pcap_format, "little-endian-us")
            self.assertEqual(report.total_frames, 15)
            self.assertEqual(report.vlan_frames, 2)
            self.assertEqual(report.modbus_requests, 8)
            self.assertEqual(report.modbus_responses, 7)
            self.assertEqual(report.matched_transactions, 7)
            self.assertEqual(report.normal_responses, 5)
            self.assertEqual(report.exception_responses, 2)
            self.assertEqual(report.unanswered_timeouts, 1)
            self.assertEqual(report.orphan_responses, 0)

            self.assertAlmostEqual(report.latency_ms.min_ms or 0.0, 3.4, places=3)
            self.assertAlmostEqual(report.latency_ms.max_ms or 0.0, 182.5, places=3)
            self.assertAlmostEqual(report.latency_ms.avg_ms or 0.0, 31.243, places=3)
            self.assertAlmostEqual(report.latency_ms.p95_ms or 0.0, 130.51, places=2)

            exc_codes = sorted(e.exception_code for e in report.exceptions)
            self.assertEqual(exc_codes, [0x02, 0x04])
            self.assertEqual(report.timeouts[0].unit_id, 4)
            self.assertEqual(report.timeouts[0].transaction_id, 8)
            self.assertEqual(len(report.slow_transactions), 1)
            self.assertEqual(report.slow_transactions[0].unit_id, 2)
            self.assertAlmostEqual(report.slow_transactions[0].rtt_ms, 182.5, places=3)

    def test_big_endian_and_nanosecond_pcap_headers_with_non_tcp_noise(self) -> None:
        req_adu = b"\x00\x2a\x00\x00\x00\x06\x05\x03\x00\x00\x00\x02"
        resp_adu = b"\x00\x2a\x00\x00\x00\x07\x05\x03\x04\x00\x64\x00\xc8"

        req_frame = build_modbus_tcp_frame(
            src_mac=b"\xaa\xbb\xcc\x00\x00\x01",
            dst_mac=b"\xaa\xbb\xcc\x00\x00\x02",
            src_ip="192.168.1.10",
            dst_ip="192.168.1.20",
            src_port=55000,
            dst_port=502,
            seq=1,
            ack=1,
            mbap_pdu=req_adu,
            vlan_id=42,
        )
        resp_frame = build_modbus_tcp_frame(
            src_mac=b"\xaa\xbb\xcc\x00\x00\x02",
            dst_mac=b"\xaa\xbb\xcc\x00\x00\x01",
            src_ip="192.168.1.20",
            dst_ip="192.168.1.10",
            src_port=502,
            dst_port=55000,
            seq=1,
            ack=1 + len(req_adu),
            mbap_pdu=resp_adu,
            vlan_id=42,
        )
        # ARP frame (EtherType 0x0806) should be counted as Ethernet frame and safely ignored
        arp_noise = b"\xff" * 6 + b"\xaa\xbb\xcc\x00\x00\x01" + b"\x08\x06" + (b"\x00" * 28)

        records = [
            (1700000000.000000, arp_noise),
            (1700000000.010000, req_frame),
            (1700000000.022500, resp_frame),
        ]

        variants = [
            (">", False, "big-endian-us"),
            ("<", True, "little-endian-ns"),
            (">", True, "big-endian-ns"),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, (endian, ns, expected_fmt) in enumerate(variants):
                pcap_file = Path(tmpdir) / f"variant_{idx}.pcap"
                write_pcap_records(pcap_file, records, endian=endian, nanosecond=ns)
                report = analyze_pcap(pcap_file)
                self.assertEqual(report.pcap_format, expected_fmt)
                self.assertEqual(report.total_frames, 3)
                self.assertEqual(report.vlan_frames, 2)
                self.assertEqual(report.matched_transactions, 1)
                self.assertAlmostEqual(report.latency_ms.avg_ms or 0.0, 12.5, places=2)

    def test_markdown_and_json_report_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "sample.pcap"
            generate_sample_pcap(pcap_path)
            report = analyze_pcap(pcap_path)

            md = render_markdown(report)
            self.assertIn("# Modbus TCP PCAP Diagnostic Report", md)
            self.assertIn("Illegal Data Address", md)
            self.assertIn("Slave Device Failure", md)
            self.assertIn("182.500 ms", md)

            parsed_json = json.loads(render_json(report))
            self.assertEqual(parsed_json["modbus_requests"], 8)
            self.assertEqual(parsed_json["exception_responses"], 2)
            self.assertEqual(parsed_json["unanswered_timeouts"], 1)

    def test_cli_generate_sample_and_analyze_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "cli_sample.pcap"
            md_path = Path(tmpdir) / "report.md"
            json_path = Path(tmpdir) / "report.json"

            self.assertEqual(cli_main(["generate-sample", "--out", str(pcap_path)]), 0)
            self.assertTrue(pcap_path.is_file())

            self.assertEqual(
                cli_main(
                    [
                        "analyze",
                        "--pcap",
                        str(pcap_path),
                        "--format",
                        "markdown",
                        "--out",
                        str(md_path),
                    ]
                ),
                0,
            )
            self.assertIn("Modbus TCP PCAP Diagnostic Report", md_path.read_text(encoding="utf-8"))

            self.assertEqual(
                cli_main(
                    [
                        "analyze",
                        "--pcap",
                        str(pcap_path),
                        "--format",
                        "json",
                        "--out",
                        str(json_path),
                    ]
                ),
                0,
            )
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["matched_transactions"], 7)


if __name__ == "__main__":
    unittest.main()
