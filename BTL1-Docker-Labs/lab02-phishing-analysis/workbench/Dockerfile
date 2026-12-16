FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    dnsutils \
    whois \
    file \
    binutils \
    libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY generate_phishing_labs.py /lab/generate_phishing_labs.py
CMD ["sh", "-c", "python3 /lab/generate_phishing_labs.py && tail -f /dev/null"]
