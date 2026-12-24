FROM internetsystemsconsortium/bind9:9.18
# Authoritative for lab.test and recursive for the lab subnet only. Query logging on.
COPY named.conf /etc/bind/named.conf
COPY db.lab.test /etc/bind/db.lab.test
# named drops privileges to the "bind" user and then checks that its working directory and the query-log
# directory are writable; in this image neither is, so named exits(1) at startup. Make both writable so the
# closed lab's resolver starts. (Throwaway lab only; nothing here is exposed.)
RUN mkdir -p /var/log/dexguarddz && chmod 0777 /var/log/dexguarddz /var/cache/bind
