FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        frr \
        frr-pythontools \
        nftables \
        netbase \
        iproute2 \
        iputils-ping \
        procps \
        python3 \
        tcpdump \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/frr /var/log/lab /etc/frr

COPY configs/nftables/nftables.conf /etc/nftables.conf.template
COPY configs/frr/fw-core/daemons /etc/frr/daemons
COPY configs/frr/fw-core/vtysh.conf /etc/frr/vtysh.conf
COPY configs/frr/fw-core/frr.conf /etc/frr/frr.conf.template
COPY docker/firewall/entrypoint.sh /usr/local/bin/firewall-entrypoint.sh
COPY docker/firewall/kmsg_logger.py /opt/lab/kmsg_logger.py

RUN chown frr:frr /etc/frr/daemons /etc/frr/vtysh.conf \
    && chmod 0640 /etc/frr/daemons /etc/frr/vtysh.conf \
    && chmod 0755 /usr/local/bin/firewall-entrypoint.sh /opt/lab/kmsg_logger.py

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/firewall-entrypoint.sh"]
