#!/bin/sh
set -eu

if [ -n "${LAB_GATEWAY:-}" ]; then
    i=0
    while [ "$i" -lt 40 ]; do
        if ip route replace default via "$LAB_GATEWAY"; then
            break
        fi
        i=$((i + 1))
        sleep 0.25
    done
    ip route replace default via "$LAB_GATEWAY"
fi

if [ "${ENABLE_SSHD:-0}" = "1" ]; then
    /usr/sbin/sshd
fi

if [ "${LAB_ROLE:-}" = "plc" ]; then
    exec python3 /opt/lab/plc_server.py
fi

if [ "${LAB_ROLE:-}" = "hmi" ]; then
    python3 /opt/lab/hmi_poll.py --loop --interval 5 >/var/log/hmi-poll.log 2>&1 &
fi

exec "$@"
