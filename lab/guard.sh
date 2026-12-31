#!/bin/bash
# Starts a second copy of a computer with fail2ban in front of its services, set up the usual way: the
# jails that come with fail2ban, their default limits, and the log files that the services write.
# Usage: guard.sh IMAGE NAME IP normal|aggressive
set -euo pipefail
image=$1 name=$2 ip=$3 mode=$4
docker build -q -t "lab-$image-$mode" - > /dev/null <<END
FROM lab-$image
RUN apt-get -qq update && apt-get -qq -y install --no-install-recommends fail2ban nftables > /dev/null
RUN rm -f /etc/fail2ban/jail.d/* /lab/ready; touch /var/log/auth.log /var/log/mail.log /var/log/vsftpd.log; \
  jail() { command -v \$1 > /dev/null || return 0; shift; for j in "\$@"; do printf "[%s]\nenabled = true\n" \$j; done; }; \
  { printf "[DEFAULT]\nbanaction = nftables-multiport\nbanaction_allports = nftables-allports\nbackend = auto\n"; \
    printf "[sshd]\nenabled = true\nmode = $mode\nlogpath = /var/log/auth.log\n"; \
    jail apache2 apache-auth apache-badbots apache-noscript apache-overflows apache-botsearch; \
    jail nginx nginx-http-auth nginx-botsearch; jail vsftpd vsftpd; \
    jail proftpd proftpd; jail postfix postfix; jail dovecot dovecot; \
    command -v postfix > /dev/null && printf "[postfix]\nmode = $mode\nlogpath = /var/log/mail.log\n[dovecot]\nmode = $mode\nlogpath = /var/log/mail.log\n"; true; \
  } > /etc/fail2ban/jail.local; systemctl enable fail2ban
END
docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --name "$name" --network lab --ip "$ip" "lab-$image-$mode" > /dev/null
echo "$ip $name" >> "$(dirname "$0")/../work/hosts"
for _ in $(seq 120); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
# The guard must work, or "never blocked" means nothing: made-up log lines have to block 203.0.113.7.
for i in 1 2 3 4 5 6; do docker exec "$name" logger -t 'sshd[99]' "Failed password for root from 203.0.113.7 port 4000$i ssh2"; sleep 1; done
works=no
for _ in $(seq 20); do docker exec "$name" fail2ban-client status sshd 2>&1 | grep -q 'Banned IP list:.*203.0.113.7' && works=yes && break; sleep 1; done
echo "$name guard works: $works, jails: $(docker exec "$name" fail2ban-client status 2>&1 | sed -n 's/.*Jail list:[[:space:]]*//p')"
if [ $works = no ]; then
    docker exec "$name" bash -c 'fail2ban-client status sshd; tail -15 /var/log/fail2ban.log; tail -4 /var/log/auth.log; systemctl --no-pager status fail2ban rsyslog | head -30' 2>&1 | sed "s/^/   $name: /" | cut -c1-220
fi
