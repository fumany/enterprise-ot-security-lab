FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        iputils-tracepath \
        nmap \
        netcat-openbsd \
        openssh-client \
        openssh-server \
        procps \
        tcpdump \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd /root/.ssh \
    && ssh-keygen -A \
    && echo "root:lab-jump-only" | chpasswd

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY docker/lab-node/entrypoint.sh /usr/local/bin/lab-entrypoint.sh
COPY docker/lab-node/plc_server.py /opt/lab/plc_server.py
COPY docker/lab-node/hmi_poll.py /opt/lab/hmi_poll.py
COPY docker/lab-node/sshd_config /etc/ssh/sshd_config

RUN chmod 0755 /usr/local/bin/lab-entrypoint.sh /opt/lab/plc_server.py /opt/lab/hmi_poll.py

ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
CMD ["sleep", "infinity"]
