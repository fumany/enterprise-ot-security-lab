#!/bin/bash
set -euo pipefail

iface_for() {
    local ip="$1"
    ip -o -4 addr show | awk -v ip="$ip" '$4 ~ ("^" ip "/") {print $2; exit}'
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
    echo "suricata timed out waiting for $ip" >&2
    ip -o -4 addr show >&2 || true
    exit 1
}

for addr in 10.0.10.20 10.0.20.20 10.0.30.20 10.0.40.20 10.0.50.10; do
    wait_for_addr "$addr"
done

IFACE_EXT="$(iface_for 10.0.10.20)"
IFACE_DMZ="$(iface_for 10.0.20.20)"
IFACE_CORP="$(iface_for 10.0.30.20)"
IFACE_OT="$(iface_for 10.0.40.20)"
IFACE_MGMT="$(iface_for 10.0.50.10)"

mkdir -p /var/log/lab /etc/suricata/rules
sed \
    -e "s/IFACE_EXT/${IFACE_EXT}/" \
    -e "s/IFACE_DMZ/${IFACE_DMZ}/" \
    -e "s/IFACE_CORP/${IFACE_CORP}/" \
    -e "s/IFACE_OT/${IFACE_OT}/" \
    -e "s/IFACE_MGMT/${IFACE_MGMT}/" \
    /etc/suricata/suricata.yaml.template > /etc/suricata/suricata.yaml

# classification/reference files live next to the stock config
if [ -f /usr/share/suricata/classification.config ] && [ ! -s /etc/suricata/classification.config ]; then
    cp /usr/share/suricata/classification.config /etc/suricata/classification.config || true
fi

echo "suricata listening on ${IFACE_EXT} ${IFACE_DMZ} ${IFACE_CORP} ${IFACE_OT} ${IFACE_MGMT}"
exec suricata -c /etc/suricata/suricata.yaml --af-packet -vv
