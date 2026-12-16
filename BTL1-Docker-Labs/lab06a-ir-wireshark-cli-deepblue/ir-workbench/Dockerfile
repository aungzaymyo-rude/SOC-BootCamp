FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-scapy \
    tshark \
    tcpdump \
    git \
    curl \
    unzip \
    file \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY generate_ir_pcaps.py /lab/generate_ir_pcaps.py
COPY entrypoint.sh /lab/entrypoint.sh
RUN sed -i 's/\r$//' /lab/entrypoint.sh && chmod +x /lab/entrypoint.sh

CMD ["/lab/entrypoint.sh"]
