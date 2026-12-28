#!/usr/bin/env python3
"""Ensure the mounted firewall drop log exists and receives a boot marker."""

from __future__ import annotations

import time
from pathlib import Path

LOG_PATH = Path("/var/log/lab/firewall-drops.log")


def main() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.touch()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(f"{stamp} NFT-READY firewall drop log initialized\n")


if __name__ == "__main__":
    main()
