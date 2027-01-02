#!/bin/bash
# Lets the services take connections from the network. Each keeps the texts it shows by default.
set -euo pipefail
postconf -e 'inet_interfaces = all' 'myhostname = mail.lab.test'
sed -i 's/^Listen localhost:631/Listen *:631/; s/^\( *\)Order allow,deny/\1Order allow,deny\n\1Allow all/' /etc/cups/cupsd.conf
for d in /etc/postgresql/*/main; do
    echo "listen_addresses = '*'" >> "$d/postgresql.conf"
    echo 'host all all 172.30.0.0/24 scram-sha-256' >> "$d/pg_hba.conf"
done
sed -i 's/^bind .*/bind 0.0.0.0/; s/^protected-mode yes/protected-mode no/' /etc/redis/redis.conf
printf 'agentaddress udp:161\nrocommunity public 172.30.0.0/24\n' > /etc/snmp/snmpd.conf
printf '[files]\npath = /srv\n' > /etc/rsyncd.conf
printf 'listener 1883 0.0.0.0\nallow_anonymous true\n' > /etc/mosquitto/conf.d/lab.conf
printf '\nfrontend stats\n    mode http\n    bind *:8404\n    stats enable\n    stats uri /\n' >> /etc/haproxy/haproxy.cfg
sed -i 's/^-l 127.0.0.1/-l 0.0.0.0/; s/^-l ::1//' /etc/memcached.conf
# This one loads the settings of systemd again in the middle of the start, and then xrdp never gets ready.
systemctl mask nut-driver-enumerator.path nut-driver-enumerator.service > /dev/null 2>&1
sed -i 's/^MODE=.*/MODE=netserver/' /etc/nut/nut.conf
echo 'LISTEN 0.0.0.0 3493' >> /etc/nut/upsd.conf
printf '[dummy]\n driver = dummy-ups\n port = /etc/nut/dummy.dev\n' >> /etc/nut/ups.conf; echo 'ups.status: OL' > /etc/nut/dummy.dev
[ -f /etc/default/rsync ] && sed -i 's/^RSYNC_ENABLE=.*/RSYNC_ENABLE=true/' /etc/default/rsync
systemctl enable rsync ssh postfix dovecot smbd cups postgresql memcached snmpd slapd squid haproxy proftpd xrdp redis-server mosquitto
