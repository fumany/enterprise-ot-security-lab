#!/bin/bash
set -euo pipefail

if [ -n "${LAB_GATEWAY:-}" ]; then
    i=0
    while [ "$i" -lt 40 ]; do
        if ip route replace default via "$LAB_GATEWAY"; then
            break
        fi
        i=$((i + 1))
        sleep 0.25
    done
fi

IFACE="$(ip -o -4 addr show | awk '/10\.0\.30\.2\// {print $2; exit}')"
if [ -z "$IFACE" ]; then
    echo "corp-router missing 10.0.30.2" >&2
    exit 1
fi

ip link set "$IFACE" multicast on 2>/dev/null || true

sed "s/interface eth0/interface ${IFACE}/g" /etc/frr/frr.conf.template > /etc/frr/frr.conf
chown frr:frr /etc/frr/frr.conf
chmod 0640 /etc/frr/frr.conf

mkdir -p /var/run/frr
chown frr:frr /var/run/frr
/usr/lib/frr/frrinit.sh start

echo "corp-router ready on ${IFACE}"
exec sleep infinity
