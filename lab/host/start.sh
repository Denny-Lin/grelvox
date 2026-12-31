#!/bin/bash
# Starts the services. The database takes connections from the network and has one user who may use them.
[ "$ROLE" = more ] && exec bash /lab/start-more.sh
[ "$ROLE" = rest ] && exec /sbin/init
. /etc/os-release
mkdir -p /run/sshd /run/named /run/mysqld /run/vsftpd/empty /run/php-fpm
/usr/sbin/sshd -E /var/log/sshd.log
if [ "$ID" = rocky ]; then
    php-fpm; httpd; nginx; named -u named; vsftpd /etc/vsftpd/vsftpd.conf &
    [ -d /var/lib/mysql/mysql ] || mariadb-install-db --user=mysql > /dev/null
else
    apachectl start; nginx; chown bind /run/named; named -u bind; vsftpd /etc/vsftpd.conf &
fi
chown mysql /run/mysqld
mysqld=$(command -v mysqld mariadbd /usr/libexec/mariadbd | head -1)
"$mysqld" --user=mysql --bind-address=0.0.0.0 &
sql=$(command -v mysql mariadb | head -1)
for _ in $(seq 60); do
    "$sql" -e "CREATE USER IF NOT EXISTS app@'%' IDENTIFIED BY 'labpassword'" 2>/dev/null && break
    sleep 1
done
touch /lab/ready
exec sleep infinity
