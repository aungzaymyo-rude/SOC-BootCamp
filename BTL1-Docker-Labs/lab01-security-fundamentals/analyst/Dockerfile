FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    iproute2 \
    iputils-ping \
    traceroute \
    dnsutils \
    net-tools \
    netcat-openbsd \
    curl \
    whois \
    tcpdump \
    ldap-utils \
    openssh-client \
    ftp \
    vim \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
CMD ["sleep", "infinity"]
