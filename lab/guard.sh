#!/bin/bash
# Starts a second copy of a computer with fail2ban in front of its services, set up the usual way: the
# jails that come with fail2ban, their default limits, and the log files that the services write.
# Usage: guard.sh IMAGE NAME IP normal|aggressive
set -euo pipefail
image=$1 name=$2 ip=$3 mode=$4
docker run -d --name "$name" --cap-add NET_ADMIN --network lab --ip "$ip" "lab-$image" > /dev/null
docker exec "$name" bash -c '
    apt-get -qq update
    apt-get -qq -y install --no-install-recommends fail2ban nftables rsyslog > /dev/null
    rsyslogd
    touch /var/log/{auth.log,mail.log,vsftpd.log,daemon.log}
    rm -f /etc/fail2ban/jail.d/*
    has() { command -v "$1" > /dev/null; }
    {
        printf "[DEFAULT]\nbanaction = nftables-multiport\nbanaction_allports = nftables-allports\nbackend = polling\n"
        printf "[sshd]\nenabled = true\nmode = '"$mode"'\nlogpath = /var/log/sshd.log\n"
        has apache2 && printf "[apache-auth]\nenabled = true\n[apache-badbots]\nenabled = true\n[apache-noscript]\nenabled = true\n[apache-overflows]\nenabled = true\n[apache-botsearch]\nenabled = true\n"
        has nginx && printf "[nginx-http-auth]\nenabled = true\n[nginx-botsearch]\nenabled = true\n"
        has vsftpd && printf "[vsftpd]\nenabled = true\nlogpath = /var/log/vsftpd.log\n"
        has proftpd && printf "[proftpd]\nenabled = true\nlogpath = /var/log/proftpd/proftpd.log\n"
        has postfix && printf "[postfix]\nenabled = true\nmode = '"$mode"'\nlogpath = /var/log/mail.log\n"
        has dovecot && printf "[dovecot]\nenabled = true\nmode = '"$mode"'\nlogpath = /var/log/mail.log\n"
    } > /etc/fail2ban/jail.local
    fail2ban-server -b > /dev/null
    sleep 5
    fail2ban-client status | tail -1
' 2>&1 | tail -4
echo "$ip $name" >> "$(dirname "$0")/../work/hosts"
