FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
COPY collect.py /opt/collect.py
CMD ["python3", "/opt/collect.py"]
