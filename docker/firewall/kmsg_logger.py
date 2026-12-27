#!/usr/bin/env python3
"""Copy nftables drop logs from /dev/kmsg into the mounted lab log directory."""

from __future__ import annotations

import os
import socket
import time
from pathlib import Path

LOG_PATH = Path("/var/log/lab/firewall-drops.log")
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "10.0.50.20")
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "514"))
PREFIXES = ("NFT-DROP", "NFT-INPUT-DROP")


def emit_syslog(message: str) -> None:
    payload = f"<134>fw-core nftables: {message}".encode("utf-8", "replace")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(payload, (SYSLOG_HOST, SYSLOG_PORT))
    except OSError:
        pass
    finally:
        sock.close()


def main() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            with open("/dev/kmsg", "r", encoding="utf-8", errors="replace") as kmsg:
                os.set_blocking(kmsg.fileno(), False)
                kmsg.seek(0, os.SEEK_END)
                while True:
                    line = kmsg.readline()
                    if not line:
                        time.sleep(0.2)
                        continue
                    text = line.split(";", 1)[-1].strip()
                    if any(prefix in text for prefix in PREFIXES):
                        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        record = f"{stamp} {text}"
                        with LOG_PATH.open("a", encoding="utf-8") as handle:
                            handle.write(record + "\n")
                        emit_syslog(text)
        except OSError:
            time.sleep(1)


if __name__ == "__main__":
    main()
