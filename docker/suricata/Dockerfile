FROM jasonish/suricata:8.0.9

USER root

RUN mkdir -p /etc/suricata/rules /var/log/lab \
    && (command -v ip >/dev/null || microdnf install -y iproute || yum install -y iproute || true)

COPY configs/suricata/suricata.yaml /etc/suricata/suricata.yaml.template
COPY configs/suricata/local.rules /etc/suricata/rules/local.rules
COPY docker/suricata/entrypoint.sh /usr/local/bin/suricata-entrypoint.sh

RUN chmod 0755 /usr/local/bin/suricata-entrypoint.sh \
    && if [ ! -f /etc/suricata/classification.config ]; then \
         printf '%s\n' \
           'config classification: attempted-recon,Attempted Information Leak,2' \
           'config classification: attempted-admin,Attempted Administrator Privilege Gain,1' \
           > /etc/suricata/classification.config; \
       fi \
    && touch /etc/suricata/reference.config /etc/suricata/threshold.config

ENTRYPOINT ["/usr/local/bin/suricata-entrypoint.sh"]
