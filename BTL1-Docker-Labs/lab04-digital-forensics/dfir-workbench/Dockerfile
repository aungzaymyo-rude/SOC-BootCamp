FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-pil \
    libimage-exiftool-perl \
    scalpel \
    sleuthkit \
    steghide \
    dosfstools \
    mtools \
    zip \
    unzip \
    file \
    binutils \
    xxd \
    john \
    openssl \
    curl \
    wget \
    && pip3 install --no-cache-dir --break-system-packages volatility3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY build_forensic_artifacts.py /lab/build_forensic_artifacts.py

CMD ["sh", "-c", "python3 /lab/build_forensic_artifacts.py && tail -f /dev/null"]
