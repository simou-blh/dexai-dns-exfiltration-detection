# Server side of the tunnel tools, for the CLOSED lab only (lab/README.md). Built by `lab.ps1 build`;
# it is never run until `docker compose up`. These servers answer only their delegated subzone of
# lab.test on the internal labnet. They exfiltrate nothing: the client sends random bytes made in the lab.
#
# debian:11 (bullseye) is used because DNS-Shell is a Python 2 tool. Nothing here reaches the real
# Internet at run time; the Internet is used only while this image is built, to clone the tools.
FROM debian:bullseye-20250113-slim

# Pinned commits of the three tools that Debian does not package. Public repositories, fixed by SHA.
ARG DNSCAT2_REPO=https://github.com/iagox86/dnscat2.git
ARG DNSCAT2_SHA=42f8d783488836c0e24ff25571684170be0a0cc2
ARG OZYMANDNS_REPO=https://github.com/janprunk/ozymandns.git
ARG OZYMANDNS_SHA=f5f3b2990d6eb3410c12ba5a5c7116cb152245ec
ARG DNSSHELL_REPO=https://github.com/sensepost/DNS-Shell.git
ARG DNSSHELL_SHA=32f43d41d4299196d2e9feee968f6f8805a8a6bd

# Debian 11 (bullseye) is past regular support; its point-release .debs get pulled from the live mirror,
# which 404s the exact versions the base image indexes. Pin BOTH the base image tag (FROM, above) and apt
# to the same fixed snapshot date (2025-01-13), so the pre-installed packages and the archive agree and
# this closed lab builds reproducibly. Build-time Internet only; nothing here reaches the Internet at run.
RUN { echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20250113T000000Z/ bullseye main'; \
      echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20250113T000000Z/ bullseye-security main'; \
      echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20250113T000000Z/ bullseye-updates main'; } > /etc/apt/sources.list \
 && rm -rf /etc/apt/sources.list.d/* \
 && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends \
      git ca-certificates build-essential curl procps iproute2 \
      iodine dns2tcp \
      perl libnet-dns-perl libmime-base32-perl libwww-perl \
      ruby ruby-dev \
      python2 python2-dev \
    && rm -rf /var/lib/apt/lists/*

# dnscat2 server (Ruby). Pinned, then its gems are installed from the Internet at build time.
RUN git clone "$DNSCAT2_REPO" /opt/dnscat2 \
    && git -C /opt/dnscat2 checkout "$DNSCAT2_SHA" \
    && gem install --no-document bundler \
    && cd /opt/dnscat2/server && bundle install

# OzymanDNS (Perl: nomde.pl server, droute.pl/geta.pl client, glance.c helper). Pinned, glance compiled.
RUN git clone "$OZYMANDNS_REPO" /opt/ozymandns \
    && git -C /opt/ozymandns checkout "$OZYMANDNS_SHA" \
    && cc -o /opt/ozymandns/glance /opt/ozymandns/glance.c || true

# MIME::Base32 1.303 (Debian bullseye) dropped the legacy "RFC" import tag and the decode/encode aliases.
# Rewrite the pinned OzymanDNS Perl to the current API (encode_base32/decode_base32, RFC4648 base32 -- the
# same alphabet, no behaviour change) so the server runs in the closed lab.
RUN sed -i -e 's/use MIME::Base32 qw ( RFC );/use MIME::Base32;/' \
           -e 's/MIME::Base32::decode(/MIME::Base32::decode_base32(/g' \
           -e 's/MIME::Base32::encode(/MIME::Base32::encode_base32(/g' \
    /opt/ozymandns/nomde.pl /opt/ozymandns/geta.pl /opt/ozymandns/droute.pl /opt/ozymandns/aska.pl

# DNS-Shell (Python 2 listener). Pinned, then pip for 2.7 and its two pure-Python deps.
RUN git clone "$DNSSHELL_REPO" /opt/DNS-Shell \
    && git -C /opt/DNS-Shell checkout "$DNSSHELL_SHA" \
    && curl -fsSL https://bootstrap.pypa.io/pip/2.7/get-pip.py -o /tmp/get-pip.py \
    && python2 /tmp/get-pip.py && python2 -m pip install "dnslib==0.9.23" "requests==2.27.1" && rm /tmp/get-pip.py

COPY servers.sh /opt/servers.sh
COPY serve_one.sh /opt/serve_one.sh
COPY dns2tcpd.conf /opt/dns2tcpd.conf
RUN chmod +x /opt/servers.sh /opt/serve_one.sh
CMD ["/opt/servers.sh"]
