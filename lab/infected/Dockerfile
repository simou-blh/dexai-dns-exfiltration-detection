# Client side of the tunnels, closed lab only. The owner reviews and builds this image.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      iodine dns2tcp dnsutils python3 python3-dnslib python3-yaml ruby git ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/tools /out
COPY schedule.yml /opt/schedule.yml
COPY run_client.py /opt/run_client.py
CMD ["python3", "/opt/run_client.py"]
