#!/bin/sh
set -eu

# Suricata shares fw-core's network namespace (compose network_mode: service:fw-core),
# so it inspects packets on every firewall zone interface as traffic is forwarded/dropped.

wait_for_ifaces() {
    i=0
    while [ "$i" -lt 60 ]; do
        count="$(ip -o link show 2>/dev/null | awk -F': ' '$2 != "lo" {print $2}' | sed 's/@.*//' | wc -l | tr -d ' ')"
        if [ "$count" -ge 5 ]; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.5
    done
    echo "suricata: timed out waiting for fw-core interfaces" >&2
    ip -o link show >&2 || true
    exit 1
}

wait_for_ifaces

IFACES="$(ip -o link show | awk -F': ' '$2 != "lo" {print $2}' | sed 's/@.*//' | sort -u)"
if [ -z "$IFACES" ]; then
    echo "suricata: no capture interfaces found" >&2
    exit 1
fi

mkdir -p /var/log/lab /etc/suricata/rules
if [ -f /usr/share/suricata/classification.config ]; then
    cp /usr/share/suricata/classification.config /etc/suricata/classification.config
fi
if [ -f /usr/share/suricata/reference.config ]; then
    cp /usr/share/suricata/reference.config /etc/suricata/reference.config
fi
touch /etc/suricata/threshold.config
if [ ! -s /etc/suricata/classification.config ]; then
    printf '%s\n' \
      'config classification: attempted-recon,Attempted Information Leak,2' \
      'config classification: attempted-admin,Attempted Administrator Privilege Gain,1' \
      > /etc/suricata/classification.config
fi

AF_PACKET_FILE="$(mktemp)"
CLUSTER=90
for iface in $IFACES; do
    CLUSTER=$((CLUSTER + 1))
    cat >> "$AF_PACKET_FILE" <<EOF
  - interface: ${iface}
    cluster-id: ${CLUSTER}
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes
EOF
done

# Replace the AF_PACKET_INTERFACES marker with the generated block.
awk -v blockfile="$AF_PACKET_FILE" '
  $0 == "AF_PACKET_INTERFACES" {
    while ((getline line < blockfile) > 0) print line
    close(blockfile)
    next
  }
  { print }
' /etc/suricata/suricata.yaml.template > /etc/suricata/suricata.yaml
rm -f "$AF_PACKET_FILE"

echo "suricata listening on: $(echo "$IFACES" | tr '\n' ' ')"
exec suricata -c /etc/suricata/suricata.yaml --af-packet -vv
