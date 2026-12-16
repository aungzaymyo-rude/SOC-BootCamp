FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    openssh-server \
    vsftpd \
    python3 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/run/sshd /var/run/vsftpd/empty /srv/ftp \
    && useradd -m -s /bin/bash webadmin \
    && echo "webadmin:Summer2026!" | chpasswd \
    && echo "User-agent: *\nDisallow: /internal-backup/\nDisallow: /admin-portal/" > /var/www/html/robots.txt \
    && mkdir -p /var/www/html/internal-backup \
    && echo "BTL1_LAB01_WEB_FLAG{recon_enumerated_robots_txt}" > /var/www/html/internal-backup/notes.txt \
    && echo "Welcome to Cerulean Corp Intranet Portal (Apache/Nginx Lab Target)" > /var/www/html/index.html \
    && echo "anonymous_enable=YES\nlocal_enable=NO\nwrite_enable=NO\nanon_root=/srv/ftp\nftpd_banner=Welcome to Cerulean Pure-Lab FTP (Max 50 Users)\nlisten=YES\nlisten_ipv6=NO\nseccomp_sandbox=NO" > /etc/vsftpd.conf \
    && echo "BTL1_LAB01_FTP_FLAG{anonymous_ftp_banner_check}" > /srv/ftp/readme.txt

COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

EXPOSE 21 22 80 8080
CMD ["/entrypoint.sh"]
