#!/bin/bash
set -euo pipefail

iface_for() {
    local ip="$1"
    local iface
    iface="$(ip -o -4 addr show | awk -v ip="$ip" '$4 ~ ("^" ip "/") {print $2; exit}')"
    if [ -z "$iface" ]; then
        echo "missing interface for $ip" >&2
        ip -o -4 addr show >&2 || true
        exit 1
    fi
    echo "$iface"
}

wait_for_addr() {
    local ip="$1"
    local i=0
    while [ "$i" -lt 50 ]; do
        if ip -o -4 addr show | grep -q " ${ip}/"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.2
    done
    echo "timed out waiting for $ip" >&2
    exit 1
}

for addr in 10.0.10.1 10.0.20.1 10.0.30.1 10.0.40.1 10.0.50.1; do
    wait_for_addr "$addr"
done

EXT_IF="$(iface_for 10.0.10.1)"
DMZ_IF="$(iface_for 10.0.20.1)"
CORP_IF="$(iface_for 10.0.30.1)"
OT_IF="$(iface_for 10.0.40.1)"
MGMT_IF="$(iface_for 10.0.50.1)"

sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null || true
for iface in "$EXT_IF" "$DMZ_IF" "$CORP_IF" "$OT_IF" "$MGMT_IF"; do
    sysctl -w "net.ipv4.conf.${iface}.rp_filter=0" >/dev/null 2>&1 || true
    ip link set "$iface" multicast on 2>/dev/null || true
done

# Bind nftables to the real Docker interface names for this boot.
sed \
    -e "s/\"ext0\"/\"${EXT_IF}\"/g" \
    -e "s/\"dmz0\"/\"${DMZ_IF}\"/g" \
    -e "s/\"corp0\"/\"${CORP_IF}\"/g" \
    -e "s/\"ot0\"/\"${OT_IF}\"/g" \
    -e "s/\"mgmt0\"/\"${MGMT_IF}\"/g" \
    /etc/nftables.conf.template > /etc/nftables.conf

nft -f /etc/nftables.conf

# FRR OSPF only on the corporate-facing interface (unicast neighbor peer).
sed \
    -e "s/interface corp0/interface ${CORP_IF}/g" \
    -e "s/no passive-interface corp0/no passive-interface ${CORP_IF}/g" \
    /etc/frr/frr.conf.template > /etc/frr/frr.conf
chown frr:frr /etc/frr/frr.conf
chmod 0640 /etc/frr/frr.conf

mkdir -p /var/run/frr /var/log/lab
chown frr:frr /var/run/frr
python3 /opt/lab/ensure_drop_log.py
python3 /opt/lab/drop_logger.py &
/usr/lib/frr/frrinit.sh start

echo "fw-core ready: ext=${EXT_IF} dmz=${DMZ_IF} corp=${CORP_IF} ot=${OT_IF} mgmt=${MGMT_IF} forwarding=$(cat /proc/sys/net/ipv4/ip_forward)"
exec sleep infinity
