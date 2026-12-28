#!/usr/bin/env python3
"""Write nftables drop events to the mounted lab log (Docker/Colima safe).

Primary source: `nft monitor trace` (nftrace), which works without NFLOG/kmsg.
Secondary source: /dev/kmsg when the runtime surfaces kernel LOG prefixes.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

LOG_PATH = Path("/var/log/lab/firewall-drops.log")
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "10.0.50.20")
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "514"))
PREFIXES = (
    "NFT-DROP-CORP-OT",
    "NFT-DROP-EXT-CORP",
    "NFT-DROP-EXT-OT",
    "NFT-DROP-EXT-MGMT",
    "NFT-DROP-EXT-DMZ",
    "NFT-DROP-OT-EGRESS",
    "NFT-DROP-CROSSZONE",
    "NFT-INPUT-DROP",
)
COMMENT_RE = re.compile(r'comment\s+"?(NFT-[A-Z0-9-]+)"?')
PREFIX_RE = re.compile(r"(NFT-[A-Z0-9-]+)")


def emit_syslog(message: str) -> None:
    payload = f"<134>fw-core nftables: {message}".encode("utf-8", "replace")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(payload, (SYSLOG_HOST, SYSLOG_PORT))
    except OSError:
        pass
    finally:
        sock.close()


def write_record(message: str) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"{stamp} {message}"
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    emit_syslog(message)


def classify(text: str) -> str | None:
    for prefix in PREFIXES:
        if prefix in text:
            return prefix
    match = COMMENT_RE.search(text) or PREFIX_RE.search(text)
    if match:
        token = match.group(1)
        if token.startswith("NFT-"):
            return token
    return None


def monitor_trace() -> None:
    while True:
        try:
            proc = subprocess.Popen(
                ["nft", "monitor", "trace"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for raw in proc.stdout:
                text = raw.strip()
                if not text:
                    continue
                label = classify(text)
                if label:
                    write_record(f"{label} {text}")
            proc.wait()
        except OSError:
            time.sleep(1)
        time.sleep(0.5)


def monitor_kmsg() -> None:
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
                    label = classify(text)
                    if label:
                        write_record(f"{label} {text}")
        except OSError:
            time.sleep(2)


def main() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.touch()
    write_record("NFT-READY drop logger listening (nft monitor trace + kmsg)")
    threading.Thread(target=monitor_kmsg, daemon=True).start()
    monitor_trace()


if __name__ == "__main__":
    main()
