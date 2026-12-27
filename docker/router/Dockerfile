FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        frr \
        frr-pythontools \
        iproute2 \
        iputils-ping \
        procps \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/frr /etc/frr

COPY configs/frr/corp-router/daemons /etc/frr/daemons
COPY configs/frr/corp-router/vtysh.conf /etc/frr/vtysh.conf
COPY configs/frr/corp-router/frr.conf /etc/frr/frr.conf.template
COPY docker/router/entrypoint.sh /usr/local/bin/router-entrypoint.sh

RUN chown frr:frr /etc/frr/daemons /etc/frr/vtysh.conf \
    && chmod 0640 /etc/frr/daemons /etc/frr/vtysh.conf \
    && chmod 0755 /usr/local/bin/router-entrypoint.sh

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/router-entrypoint.sh"]
