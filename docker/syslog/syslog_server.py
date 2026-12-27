#!/usr/bin/env python3
"""Minimal UDP/TCP syslog collector for the management zone."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

LOG_PATH = Path("/var/log/lab/syslog.log")
HOST = "0.0.0.0"
PORT = 514


def write_record(proto: str, addr: tuple[str, int], payload: bytes) -> None:
    text = payload.decode("utf-8", "replace").rstrip()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"{stamp} {proto} {addr[0]}:{addr[1]} {text}\n"
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(line)
    print(line, end="", flush=True)


def udp_loop() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, PORT))
    while True:
        payload, addr = sock.recvfrom(65535)
        write_record("udp", addr, payload)


def tcp_loop() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(16)
    while True:
        conn, addr = server.accept()
        with conn:
            chunks = []
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                chunks.append(data)
            if chunks:
                write_record("tcp", addr, b"".join(chunks))


def main() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=tcp_loop, daemon=True).start()
    print(f"syslog collector listening on {HOST}:{PORT}", flush=True)
    udp_loop()


if __name__ == "__main__":
    main()
