#!/bin/sh
# Start the server side of each tunnel tool, each bound to its delegated subzone of lab.test.
# CLOSED lab only. These processes answer DNS for their subzone on labnet; they receive random bytes
# from the lab client and discard them. All six tools are installed by lab/c2/Dockerfile.
set -eu
PASS="labtest"                         # shared secret for the lab tools; not a real credential
ZONE="lab.test"

# iodine server for io.lab.test (makes a tun device inside this container only)
iodined -f -c -P "$PASS" 10.52.0.1 "io.$ZONE" &

# dns2tcp server for dt.lab.test
dns2tcpd -F -d 1 -f /opt/dns2tcpd.conf &

# dnscat2 server (Ruby) for d2.lab.test
ruby /opt/dnscat2/server/dnscat2.rb --dns "domain=d2.$ZONE,host=10.53.0.3" --secret "$PASS" --no-cache &

# OzymanDNS server (nomde.pl) for oz.lab.test, serving a directory of random lab files
mkdir -p /srv/ozy && head -c 65536 /dev/urandom | base64 > /srv/ozy/payload
perl /opt/ozymandns/nomde.pl -d /srv/ozy "oz.$ZONE" &

# DNS-Shell listener (Python 2) for sh.lab.test. Its genuine CLIENT is a Windows PowerShell payload,
# so on this Linux lab the client leg is reproduced on-the-wire by the infected container (see
# lab/infected/run_client.py); the real listener runs here.
python2 /opt/DNS-Shell/DNS-shell.py -l -r "sh.$ZONE" &

echo "c2: all tunnel servers started; waiting."
wait
