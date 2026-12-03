FROM ubuntu:24.04
RUN apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install -y --no-install-recommends iproute2 nftables python3 ca-certificates util-linux && rm -rf /var/lib/apt/lists/*
