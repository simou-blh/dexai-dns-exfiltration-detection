#!/bin/sh
# Start the server side of each tunnel tool, each bound to its delegated subzone of lab.test.
# Closed lab only. These processes answer DNS for their subzone on labnet and exfiltrate nothing;
# the client sends random bytes that are written to /dev/null here.
set -eu
PASS="labtest"                         # shared secret for the lab tools; not a real credential

# iodine server for io.lab.test (creates a tun device inside this container only)
iodined -f -c -P "$PASS" 10.52.0.1 io.lab.test &

# dns2tcp server for dt.lab.test (loops data back to a local echo, so no real service is exposed)
dns2tcpd -F -d 1 -f /opt/dns2tcpd.conf &

# ozymandns / dnsshell / dnscat2 server scripts, if the owner cloned them into /opt/tools.
# Each is started here against its subzone (oz/sh/d2). Left as explicit TODOs so the image never
# pretends to run a tool that is not present:
#   [ -x /opt/tools/ozymandns/nomde.pl ] && perl /opt/tools/ozymandns/nomde.pl -i 10.53.0.3 oz.lab.test &
#   [ -x /opt/tools/dnscat2/server ]     && ruby /opt/tools/dnscat2/server/dnscat2.rb d2.lab.test --no-cache &
#   [ -f /opt/tools/dnsshell/dns-shell.py ] && python3 /opt/tools/dnsshell/dns-shell.py -liface 10.53.0.3 -mode listen &

echo "c2: servers started for the subzones present; waiting."
wait
