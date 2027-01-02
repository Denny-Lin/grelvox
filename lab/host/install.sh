#!/bin/bash
# Installs the services from the packages of one moment.
#   release      only what the distribution had on the day of its release (Ubuntu)
#   20240301     everything up to that day, from the snapshot archive
#   now          everything up to today
set -euo pipefail
state=$1 quiet=$2 role=$3
. /etc/os-release
export DEBIAN_FRONTEND=noninteractive

# Marks the computer as ready one minute after its services are allowed to start.
ready() {
    printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "sleep 60; touch /lab/ready"\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/lab-ready.service
    systemctl enable lab-ready
}
# A database user who may come from the network. Without one the database shows nothing to strangers.
dbuser() {
    printf '%s\n' '#!/bin/bash' 'sql=$(command -v mysql mariadb | head -1)' 'for _ in $(seq 60); do "$sql" -e "CREATE USER IF NOT EXISTS app@'"'%'"' IDENTIFIED BY '"'labpassword'"'" && break; sleep 1; done' > /lab/dbuser.sh
    printf '[Service]\nType=oneshot\nExecStart=/bin/bash /lab/dbuser.sh\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/lab-dbuser.service
    systemctl enable lab-dbuser
}
if [ "$ID" = rocky ]; then
    dnf -y -q upgrade
    dnf -y -q install systemd openssh-server httpd php nginx mariadb-server bind vsftpd
    rpm -qa --qf '%{NAME} %{SOURCERPM} %{EVR}\n' | sort > /lab/packages
    sed -i 's/^\( *listen *\)80;/\18080;/; s/^\( *listen *\)\[::\]:80;/\1[::]:8080;/' /etc/nginx/nginx.conf
    sed -i 's/listen-on port 53 .*/listen-on port 53 { any; };/; s/allow-query .*/allow-query { any; };/' /etc/named.conf
    systemctl enable sshd httpd nginx mariadb named vsftpd
    dbuser; ready
    exit
fi

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
c=$VERSION_CODENAME
if [ "$ID" = ubuntu ] && [[ $state = 20* ]]; then  # its snapshots need https
    echo "deb http://archive.ubuntu.com/ubuntu $c main" > /etc/apt/sources.list
    apt-get -qq update && apt-get -qq -y install --no-install-recommends ca-certificates > /dev/null
fi
case "$ID-$state" in
    ubuntu-release) echo "deb http://archive.ubuntu.com/ubuntu $c main universe" ;;
    ubuntu-now) for s in $c $c-updates $c-security; do echo "deb http://archive.ubuntu.com/ubuntu $s main universe"; done ;;
    ubuntu-*) for s in $c $c-updates $c-security; do echo "deb http://snapshot.ubuntu.com/ubuntu/${state}T000000Z $s main universe"; done ;;
    debian-now)
        for s in $c $c-updates; do echo "deb http://deb.debian.org/debian $s main"; done
        echo "deb http://deb.debian.org/debian-security $c-security main" ;;
    debian-*)
        for s in $c $c-updates; do echo "deb http://snapshot.debian.org/archive/debian/${state}T000000Z $s main"; done
        echo "deb http://snapshot.debian.org/archive/debian-security/${state}T000000Z $c-security main" ;;
esac > /etc/apt/sources.list
printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99lab
apt-get -qq update
apt-get -qq -y dist-upgrade > /dev/null
apt-get -qq -y install --no-install-recommends systemd systemd-sysv dbus iproute2 rsyslog > /dev/null
if [ "$role" = rest ]; then bash /lab/rest.sh "$quiet" "$state"; ready; exit; fi
if [ "$role" = more ]; then
    apt-get -qq -y install --no-install-recommends openssh-server postfix dovecot-imapd dovecot-pop3d samba cups postgresql redis-server \
        memcached snmpd slapd rsync squid haproxy proftpd-core mosquitto xrdp nut-server > /dev/null
    dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${source:Package} ${source:Version}\n' | sed -n 's/^installed //p' > /lab/packages
    bash /lab/more.sh
    ready
    exit
fi
db=mariadb-server; [ "$ID" = ubuntu ] && [ "$role" != maria ] && db=mysql-server
apt-get -qq -y install --no-install-recommends openssh-server apache2 libapache2-mod-php nginx $db bind9 vsftpd > /dev/null
dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${source:Package} ${source:Version}\n' | sed -n 's/^installed //p' > /lab/packages

rm -f /var/www/html/index.html
echo '<?php echo "hello";' > /var/www/html/index.php
sed -i 's/listen 80 /listen 8080 /; s/listen \[::\]:80 /listen [::]:8080 /' /etc/nginx/sites-available/default
apt-get -qq -y install --no-install-recommends ssl-cert > /dev/null; a2enmod -q ssl; a2ensite -q default-ssl
printf 'server { listen 8443 ssl; ssl_certificate /etc/ssl/certs/ssl-cert-snakeoil.pem; ssl_certificate_key /etc/ssl/private/ssl-cert-snakeoil.key; root /var/www/html; }\n' > /etc/nginx/conf.d/lab-tls.conf
sed -i 's/^listen=NO/listen=YES/; s/^listen_ipv6=YES/listen_ipv6=NO/' /etc/vsftpd.conf
if [ "$quiet" = yes ]; then
    printf 'ServerTokens Prod\nServerSignature Off\n' > /etc/apache2/conf-enabled/zz-lab.conf
    sed -i '/server_tokens/d' /etc/nginx/nginx.conf  # Debian 13 has it already
    echo 'server_tokens off;' > /etc/nginx/conf.d/lab.conf
    echo 'DebianBanner no' > /etc/ssh/sshd_config.d/lab.conf
    sed -i 's/^options {/options { version "none";/' /etc/bind/named.conf.options
fi
if [ $db = mariadb-server ]; then
    printf '[mysqld]\nbind-address = 0.0.0.0\n' > /etc/mysql/mariadb.conf.d/99-lab.cnf
    # the first one of Ubuntu 22.04 cannot make its own tables while the computer is made, and does not start without them.
    # Ubuntu 26.04 has them in /var/lib/mariadb.
    mkdir -p /etc/systemd/system/mariadb.service.d
    printf '[Service]\nExecStartPre=+/bin/sh -c "[ -d /var/lib/mysql/mysql ] || [ -d /var/lib/mariadb/mysql ] || mariadb-install-db --user=mysql"\n' > /etc/systemd/system/mariadb.service.d/lab.conf
else
    printf '[mysqld]\nbind-address = 0.0.0.0\nmysqlx-bind-address = 127.0.0.1\n' > /etc/mysql/mysql.conf.d/zz-lab.cnf
fi
systemctl disable systemd-resolved || true
dbuser; ready
