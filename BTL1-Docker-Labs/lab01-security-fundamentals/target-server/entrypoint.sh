#!/bin/bash
service ssh start
service nginx start
/usr/sbin/vsftpd /etc/vsftpd.conf &
python3 -m http.server 8080 --directory /var/www/html &
tail -f /var/log/nginx/access.log /var/log/nginx/error.log
