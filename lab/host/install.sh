#!/bin/bash
# Installs the services from the packages of one moment.
#   release      only what the distribution had on the day of its release (Ubuntu)
#   20240301     everything up to that day, from the snapshot archive
#   now          everything up to today
set -euo pipefail
state=$1 quiet=$2 role=$3
. /etc/os-release
export DEBIAN_FRONTEND=noninteractive

if [ "$ID" = rocky ]; then
    dnf -y -q upgrade
    dnf -y -q install openssh-server httpd php nginx mariadb-server bind vsftpd
    rpm -qa --qf '%{NAME} %{SOURCERPM} %{EVR}\n' | sort > /lab/packages
    ssh-keygen -A
    sed -i 's/^\( *listen *\)80;/\18080;/; s/^\( *listen *\)\[::\]:80;/\1[::]:8080;/' /etc/nginx/nginx.conf
    exit
fi

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
c=$VERSION_CODENAME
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
if [ "$role" = rest ]; then bash /lab/rest.sh; exit; fi
if [ "$role" = more ]; then
    apt-get -qq -y install --no-install-recommends openssh-server postfix dovecot-imapd dovecot-pop3d samba cups postgresql redis-server \
        memcached snmpd slapd rsync squid haproxy proftpd-core mosquitto xrdp > /dev/null
    dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${source:Package} ${source:Version}\n' | sed -n 's/^installed //p' > /lab/packages
    bash /lab/more.sh
    exit
fi
db=mariadb-server; [ "$ID" = ubuntu ] && db=mysql-server
apt-get -qq -y install --no-install-recommends openssh-server apache2 libapache2-mod-php nginx $db bind9 vsftpd > /dev/null
dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${source:Package} ${source:Version}\n' | sed -n 's/^installed //p' > /lab/packages

rm -f /var/www/html/index.html
echo '<?php echo "hello";' > /var/www/html/index.php
sed -i 's/listen 80 /listen 8080 /; s/listen \[::\]:80 /listen [::]:8080 /' /etc/nginx/sites-available/default
sed -i 's/^listen=NO/listen=YES/; s/^listen_ipv6=YES/listen_ipv6=NO/' /etc/vsftpd.conf
if [ "$quiet" = yes ]; then
    printf 'ServerTokens Prod\nServerSignature Off\n' > /etc/apache2/conf-enabled/zz-lab.conf
    echo 'server_tokens off;' > /etc/nginx/conf.d/lab.conf
    echo 'DebianBanner no' > /etc/ssh/sshd_config.d/lab.conf
    sed -i 's/^options {/options { version "none";/' /etc/bind/named.conf.options
fi
