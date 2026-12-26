"""Builds small capture files from the descriptions in cases.py. Nothing is sent on any network."""
from __future__ import annotations

import socket
import struct
from pathlib import Path

A, B = "192.0.2.10", "192.0.2.80"  # addresses reserved for documentation


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip(src, dst, protocol, body: bytes) -> bytes:
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, 64, protocol, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\0" + head[:10] + struct.pack("!H", checksum(head)) + head[12:] + body


def tcp(src, dst, sport, dport, seq, ack, flags, data=b"") -> bytes:
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(head) + len(data))
    return ip(src, dst, 6, head[:16] + struct.pack("!H", checksum(pseudo + head + data)) + head[18:] + data)


def packets(case: dict):
    if "ping" in case:
        body = struct.pack("!BBHHH", 8, 0, 0, 7, 1) + b"p" * case["ping"]
        yield 0.0, ip(A, B, 1, body[:2] + struct.pack("!H", checksum(body)) + body[4:])
        return
    port = case["port"]
    if "syn" in case:
        for n in range(case["syn"]):
            yield n * case.get("gap", 2), tcp(A, B, 40000 + n, port, 100, 0, 0x02)
        return
    data = case["data"].encode()
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    c, s = lambda *a: tcp(A, B, 40000, port, *a), lambda *a: tcp(B, A, port, 40000, *a)
    steps = [c(100, 0, 0x02), s(500, 101, 0x12), c(101, 501, 0x10), c(101, 501, 0x18, data), s(501, 101 + len(data), 0x18, answer),
             c(101 + len(data), 501 + len(answer), 0x11), s(501 + len(answer), 102 + len(data), 0x11), c(102 + len(data), 502 + len(answer), 0x10)]
    yield from ((n * 0.01, p) for n, p in enumerate(steps))


def write(path: Path, case: dict):
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for at, p in packets(case):
            f.write(struct.pack("<IIII", 1_700_000_000 + int(at), int(at % 1 * 1e6), len(p), len(p)) + p)
