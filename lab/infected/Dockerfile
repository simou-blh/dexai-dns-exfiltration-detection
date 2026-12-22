# Client side of the tunnels, CLOSED lab only (lab/README.md). Built by `lab.ps1 build`; run only under
# `docker compose up`. All six tools are installed here with no manual step: iodine and dns2tcp from
# Debian, dnscat2 / OzymanDNS / DNS-Shell cloned from their public repos at pinned commits and built in
# this image. The payload is random bytes made in the container; nothing real is sent and nothing leaves
# labnet. The Internet is used only while this image is built, to clone the tools.
FROM debian:bullseye-20250113-slim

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
      git ca-certificates build-essential iproute2 \
      iodine dns2tcp dnsutils \
      perl libnet-dns-perl libmime-base32-perl \
      python3 python3-dnslib python3-yaml \
    && rm -rf /var/lib/apt/lists/*

# dnscat2 client (C): built here into /opt/dnscat2/client/dnscat
RUN git clone "$DNSCAT2_REPO" /opt/dnscat2 \
    && git -C /opt/dnscat2 checkout "$DNSCAT2_SHA" \
    && make -C /opt/dnscat2/client

# OzymanDNS client (Perl: droute.pl / geta.pl)
RUN git clone "$OZYMANDNS_REPO" /opt/ozymandns \
    && git -C /opt/ozymandns checkout "$OZYMANDNS_SHA" \
    && cc -o /opt/ozymandns/glance /opt/ozymandns/glance.c || true

# MIME::Base32 1.303 (Debian bullseye) dropped the legacy "RFC" import tag and the decode/encode aliases.
# Rewrite the pinned OzymanDNS Perl client to the current API (encode_base32/decode_base32, RFC4648 base32 --
# the same alphabet, no behaviour change) so geta.pl/droute.pl run in the closed lab.
RUN sed -i -e 's/use MIME::Base32 qw ( RFC );/use MIME::Base32;/' \
           -e 's/MIME::Base32::decode(/MIME::Base32::decode_base32(/g' \
           -e 's/MIME::Base32::encode(/MIME::Base32::encode_base32(/g' \
    /opt/ozymandns/nomde.pl /opt/ozymandns/geta.pl /opt/ozymandns/droute.pl /opt/ozymandns/aska.pl

# DNS-Shell is cloned for reference; its genuine client is a Windows PowerShell payload, so on this
# Linux host the infected driver reproduces the DNS-Shell query SHAPE instead of running a Windows client.
RUN git clone "$DNSSHELL_REPO" /opt/DNS-Shell \
    && git -C /opt/DNS-Shell checkout "$DNSSHELL_SHA"

RUN mkdir -p /out
COPY schedule.yml /opt/schedule.yml
COPY schedule_v2.yml /opt/schedule_v2.yml
COPY run_client.py /opt/run_client.py
CMD ["python3", "/opt/run_client.py"]
