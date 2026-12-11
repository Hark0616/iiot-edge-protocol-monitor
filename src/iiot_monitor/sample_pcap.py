"""Deterministic pure-Python generator for realistic Modbus TCP PCAP captures."""

from __future__ import annotations

import socket
import struct
from collections.abc import Sequence
from pathlib import Path

_PCAP_MAGIC_LE_US = b"\xd4\xc3\xb2\xa1"


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2 == 1:
        header += b"\x00"
    total = 0
    for idx in range(0, len(header), 2):
        total += (header[idx] << 8) + header[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_modbus_tcp_frame(
    *,
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    mbap_pdu: bytes,
    vlan_id: int | None = None,
) -> bytes:
    """Construct a complete Ethernet II (+ optional 802.1Q) / IPv4 / TCP / Modbus TCP frame."""
    tcp_header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (5 << 12) | 0x018,  # 20-byte header, PSH+ACK
        65535,
        0,
        0,
    )
    ip_total_len = 20 + len(tcp_header) + len(mbap_pdu)
    ip_header_wo_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        1,
        0x4000,
        64,
        6,  # TCP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = _ipv4_checksum(ip_header_wo_csum)
    ip_header = ip_header_wo_csum[:10] + struct.pack("!H", csum) + ip_header_wo_csum[12:]

    if vlan_id is not None:
        l2_header = dst_mac + src_mac + struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, 0x0800)
    else:
        l2_header = dst_mac + src_mac + struct.pack("!H", 0x0800)

    return l2_header + ip_header + tcp_header + mbap_pdu


def _mbap_adu(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    return struct.pack("!HHHB", transaction_id, 0, 1 + len(pdu), unit_id) + pdu


def _fc_read_req(fc: int, start_addr: int, qty: int) -> bytes:
    return struct.pack("!BHH", fc, start_addr, qty)


def _fc_read_resp(fc: int, values: Sequence[int]) -> bytes:
    byte_count = len(values) * 2
    payload = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!BB", fc, byte_count) + payload


def _fc_exception_resp(fc: int, exception_code: int) -> bytes:
    return struct.pack("!BB", fc | 0x80, exception_code)


def write_pcap_records(
    path: str | Path,
    records: Sequence[tuple[float, bytes]],
    endian: str = "<",
    nanosecond: bool = False,
) -> Path:
    """Write raw `(timestamp_seconds, ethernet_frame)` records into a binary PCAP file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if endian == "<" and not nanosecond:
        magic = b"\xd4\xc3\xb2\xa1"
    elif endian == ">" and not nanosecond:
        magic = b"\xa1\xb2\xc3\xd4"
    elif endian == "<" and nanosecond:
        magic = b"\x4d\x3c\xb2\xa1"
    elif endian == ">" and nanosecond:
        magic = b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("Invalid PCAP endian/precision combination")

    scale = 1_000_000_000 if nanosecond else 1_000_000
    # Magic (4B raw) + version_major(2), version_minor(2), thiszone(4), sigfigs(4), snaplen(4), network(4)
    global_hdr = magic + struct.pack(f"{endian}HHIIII", 2, 4, 0, 0, 65535, 1)

    chunks = [global_hdr]
    pkt_hdr = struct.Struct(f"{endian}IIII")
    for ts, frame in records:
        ts_sec = int(ts)
        ts_sub = int(round((ts - ts_sec) * scale))
        chunks.append(pkt_hdr.pack(ts_sec, ts_sub, len(frame), len(frame)))
        chunks.append(frame)

    out_path.write_bytes(b"".join(chunks))
    return out_path


def generate_sample_pcap(path: str | Path) -> Path:
    """Generate a deterministic Modbus TCP PCAP file with normal, slow, exception, and timeout cases.

    Included scenarios:
      - Normal FC03 & FC04 polls across Units 1, 2, and 3 (including 802.1Q VLAN frame on Unit 1)
      - Slow FC03 response (~182.5 ms RTT) on Unit 2
      - Modbus Exception 0x02 (Illegal Data Address) on Unit 1
      - Modbus Exception 0x04 (Slave Device Failure) on Unit 3
      - Unanswered FC03 request (timeout) on Unit 4
    """
    client_mac = b"\x00\x1b\x21\xaa\x01\x01"
    plc_mac = b"\x00\x80\xf4\xbb\x02\x02"
    client_ip = "10.10.20.15"
    plc_ip = "10.10.20.50"
    client_port = 51420
    plc_port = 502

    base_ts = 1735689600.0
    seq_c = 1000
    seq_s = 5000
    records: list[tuple[float, bytes]] = []

    def add_pair(
        *,
        t_req_offset_s: float,
        rtt_ms: float | None,
        tx_id: int,
        unit_id: int,
        req_pdu: bytes,
        resp_pdu: bytes | None,
        vlan_id: int | None = None,
    ) -> None:
        nonlocal seq_c, seq_s
        req_adu = _mbap_adu(tx_id, unit_id, req_pdu)
        req_frame = build_modbus_tcp_frame(
            src_mac=client_mac,
            dst_mac=plc_mac,
            src_ip=client_ip,
            dst_ip=plc_ip,
            src_port=client_port,
            dst_port=plc_port,
            seq=seq_c,
            ack=seq_s,
            mbap_pdu=req_adu,
            vlan_id=vlan_id,
        )
        seq_c += len(req_adu)
        records.append((base_ts + t_req_offset_s, req_frame))

        if rtt_ms is not None and resp_pdu is not None:
            resp_adu = _mbap_adu(tx_id, unit_id, resp_pdu)
            resp_frame = build_modbus_tcp_frame(
                src_mac=plc_mac,
                dst_mac=client_mac,
                src_ip=plc_ip,
                dst_ip=client_ip,
                src_port=plc_port,
                dst_port=client_port,
                seq=seq_s,
                ack=seq_c,
                mbap_pdu=resp_adu,
                vlan_id=vlan_id,
            )
            seq_s += len(resp_adu)
            records.append((base_ts + t_req_offset_s + (rtt_ms / 1000.0), resp_frame))

    # 1. Normal FC03 poll on Unit 1 (802.1Q VLAN 100)
    add_pair(
        t_req_offset_s=0.010,
        rtt_ms=4.2,
        tx_id=1,
        unit_id=1,
        req_pdu=_fc_read_req(0x03, 0, 4),
        resp_pdu=_fc_read_resp(0x03, [642, 1280, 355, 100]),
        vlan_id=100,
    )
    # 2. Normal FC04 poll on Unit 1
    add_pair(
        t_req_offset_s=0.050,
        rtt_ms=5.8,
        tx_id=2,
        unit_id=1,
        req_pdu=_fc_read_req(0x04, 10, 2),
        resp_pdu=_fc_read_resp(0x04, [415, 220]),
    )
    # 3. Normal FC03 poll on Unit 2
    add_pair(
        t_req_offset_s=0.100,
        rtt_ms=7.5,
        tx_id=3,
        unit_id=2,
        req_pdu=_fc_read_req(0x03, 100, 3),
        resp_pdu=_fc_read_resp(0x03, [500, 501, 502]),
    )
    # 4. Normal FC04 poll on Unit 3
    add_pair(
        t_req_offset_s=0.150,
        rtt_ms=6.1,
        tx_id=4,
        unit_id=3,
        req_pdu=_fc_read_req(0x04, 20, 2),
        resp_pdu=_fc_read_resp(0x04, [880, 910]),
    )
    # 5. Slow FC03 response (~182.5 ms) on Unit 2
    add_pair(
        t_req_offset_s=0.200,
        rtt_ms=182.5,
        tx_id=5,
        unit_id=2,
        req_pdu=_fc_read_req(0x03, 110, 4),
        resp_pdu=_fc_read_resp(0x03, [710, 720, 730, 740]),
    )
    # 6. Modbus Exception 0x02 (Illegal Data Address) on Unit 1
    add_pair(
        t_req_offset_s=0.450,
        rtt_ms=3.4,
        tx_id=6,
        unit_id=1,
        req_pdu=_fc_read_req(0x03, 9999, 2),
        resp_pdu=_fc_exception_resp(0x03, 0x02),
    )
    # 7. Modbus Exception 0x04 (Slave Device Failure) on Unit 3
    add_pair(
        t_req_offset_s=0.500,
        rtt_ms=9.2,
        tx_id=7,
        unit_id=3,
        req_pdu=_fc_read_req(0x04, 30, 1),
        resp_pdu=_fc_exception_resp(0x04, 0x04),
    )
    # 8. Unanswered FC03 request (timeout) on Unit 4
    add_pair(
        t_req_offset_s=0.600,
        rtt_ms=None,
        tx_id=8,
        unit_id=4,
        req_pdu=_fc_read_req(0x03, 0, 2),
        resp_pdu=None,
    )

    records.sort(key=lambda item: item[0])
    return write_pcap_records(path, records, endian="<", nanosecond=False)
