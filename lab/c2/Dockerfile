# Server side of the tunnel tools, for the closed lab only. The owner reviews and builds this image.
# Tools from Debian where packaged; the rest are cloned at known tags. Nothing here is run until
# docker compose up. These servers answer only their delegated subzone of lab.test on labnet.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      iodine dns2tcp python3 python3-dnslib ruby git ca-certificates procps iproute2 \
    && rm -rf /var/lib/apt/lists/*
# ozymandns (Perl/old) and dnsshell/dnscat2 (server scripts) are cloned by the owner into /opt
# at a pinned commit before building; see lab/README.md. Placeholder dirs keep the image honest:
RUN mkdir -p /opt/tools
COPY servers.sh /opt/servers.sh
RUN chmod +x /opt/servers.sh
CMD ["/opt/servers.sh"]
