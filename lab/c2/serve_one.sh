#!/bin/sh
# Per-domain tunnel server for the CLOSED lab. One container per (tool, domain); each binds :53 on its own
# container IP, so there is no port clash between tools. Env: TOOL, DOMAIN. Random payload stays in the lab.
set -eu
PASS=labtest
case "$TOOL" in
  iodine)
    exec iodined -f -c -P "$PASS" 10.52.0.1 "$DOMAIN" ;;
  dns2tcp)
    # echo backend on 127.0.0.1:7 for the 'echo' resource (so the tunnel returns data, like a real transfer)
    perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>7,Listen=>5,Proto=>"tcp",ReuseAddr=>1);while($c=$s->accept){while(<$c>){print $c $_}}' &
    printf 'listen = 0.0.0.0\nport = 53\nuser = root\nkey = %s\ndomain = %s\nresources = echo:127.0.0.1:7\n' "$PASS" "$DOMAIN" > /tmp/d.conf
    dns2tcpd -d 1 -f /tmp/d.conf &        # NOT -F: foreground mode busy-loops at 100%% CPU on bullseye
    exec sleep infinity ;;                # keep the container (PID 1) alive; dns2tcpd runs in the background
  dnscat2)
    # --security=open: allow the unencrypted client (else the server rejects it: "requires an encrypted connection")
    exec ruby /opt/dnscat2/server/dnscat2.rb --dns "domain=$DOMAIN,host=0.0.0.0" --secret "$PASS" --security=open --no-cache ;;
  ozymandns)
    mkdir -p /srv/ozy; head -c 65536 /dev/urandom | base64 > /srv/ozy/payload
    exec perl /opt/ozymandns/nomde.pl -i 10.53.0.9 -f /srv/ozy/payload "$DOMAIN" ;;
  *) echo "unknown TOOL $TOOL" >&2; exit 2 ;;
esac
