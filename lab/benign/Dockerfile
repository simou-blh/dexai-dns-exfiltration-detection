FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends dnsutils python3 \
    && rm -rf /var/lib/apt/lists/*
COPY benign.py /opt/benign.py
CMD ["python3", "/opt/benign.py"]
