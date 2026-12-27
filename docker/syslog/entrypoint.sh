#!/bin/sh
set -eu
if [ -n "${LAB_GATEWAY:-}" ]; then
    ip route replace default via "$LAB_GATEWAY" || true
fi
exec python3 /opt/lab/syslog_server.py
