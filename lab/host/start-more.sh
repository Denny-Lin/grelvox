#!/bin/bash
# Starts the services of a computer with the role "more".
mkdir -p /run/sshd /run/haproxy /run/dovecot /run/samba /run/redis /run/proftpd
/usr/sbin/sshd -E /var/log/sshd.log
postfix start
for s in dovecot smbd cups postgresql memcached snmpd slapd squid haproxy proftpd xrdp redis-server mosquitto; do
    timeout 40 service "$s" start < /dev/null > /dev/null 2>&1 || echo "service $s failed"
done
pgrep -x memcached > /dev/null && pkill -x memcached
memcached -d -u memcache -l 0.0.0.0
pgrep -x mosquitto > /dev/null || mosquitto -d -c /etc/mosquitto/mosquitto.conf
pgrep -x dovecot > /dev/null || dovecot
rsync --daemon
touch /lab/ready
exec sleep infinity
