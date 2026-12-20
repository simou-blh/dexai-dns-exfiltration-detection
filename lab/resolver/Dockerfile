FROM internetsystemsconsortium/bind9:9.18
# Authoritative for lab.test and recursive for the lab subnet only. Query logging on.
COPY named.conf /etc/bind/named.conf
COPY db.lab.test /etc/bind/db.lab.test
RUN mkdir -p /var/log/dexai
