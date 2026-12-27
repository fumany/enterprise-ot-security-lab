FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/lab

COPY docker/syslog/syslog_server.py /opt/lab/syslog_server.py
COPY docker/syslog/entrypoint.sh /usr/local/bin/syslog-entrypoint.sh
RUN chmod 0755 /opt/lab/syslog_server.py /usr/local/bin/syslog-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/syslog-entrypoint.sh"]
