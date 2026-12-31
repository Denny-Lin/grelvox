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
    jail proftpd proftpd; \
    for j in postfix dovecot; do jail \$j \$j; command -v \$j > /dev/null && printf "mode = $mode\nlogpath = /var/log/mail.log\n"; done; true; \
  } > /etc/fail2ban/jail.local; systemctl enable fail2ban
END
docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --name "$name" --network lab --ip "$ip" "lab-$image-$mode" > /dev/null
echo "$ip $name" >> "$(dirname "$0")/../work/hosts"
for _ in $(seq 120); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
# The guard must work, or "never blocked" means nothing: made-up log lines have to block 203.0.113.7.
for i in 1 2 3 4 5 6; do docker exec "$name" logger -p auth.info -t 'sshd[99]' "Failed password for root from 203.0.113.7 port 4000$i ssh2"; sleep 1; done
works=no
for _ in $(seq 20); do docker exec "$name" fail2ban-client status sshd 2>&1 | grep -q 'Banned IP list:.*203.0.113.7' && works=yes && break; sleep 1; done
echo "$name guard works: $works, jails: $(docker exec "$name" fail2ban-client status 2>&1 | sed -n 's/.*Jail list:[[:space:]]*//p')"
# The same for the other services: each jail has to count a made-up failure of 203.0.113.8.
docker exec -i "$name" bash <<'END'
from=203.0.113.8
logger -p mail.info -t 'postfix/smtpd[99]' "NOQUEUE: reject: RCPT from unknown[$from]: 554 5.7.1 <x@lab.test>: Relay access denied; from=<a@lab.test> to=<x@lab.test> proto=ESMTP helo=<x>"
logger -p mail.info -t dovecot "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<nobodyhere>, method=PLAIN, rip=$from, lip=172.30.0.9, session=<x>"
echo "$(date '+%a %b %e %T %Y') [pid 9] [nobodyhere] FAIL LOGIN: Client \"$from\"" >> /var/log/vsftpd.log
[ -d /var/log/apache2 ] && echo "[$(date '+%a %b %d %T.000000 %Y')] [auth_basic:error] [pid 9:tid 9] [client $from:4000] AH01618: user nobodyhere not found: /x" >> /var/log/apache2/error.log
[ -d /var/log/nginx ] && echo "$(date '+%Y/%m/%d %T') [error] 9#9: *1 user \"nobodyhere\" was not found in \"/x\", client: $from, server: x, request: \"GET / HTTP/1.1\", host: \"x\"" >> /var/log/nginx/error.log
[ -d /var/log/proftpd ] && echo "$(date '+%F %T,000') lab proftpd[9] lab ($from[$from]): USER nobodyhere: no such user found from $from [$from] to 172.30.0.9:21" >> /var/log/proftpd/proftpd.log
sleep 5
for jail in $(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ,); do echo "$jail $(fail2ban-client status "$jail" | sed -n 's/.*Total failed:[[:space:]]*//p')"; done > /lab/counted
END
echo "$name failures that each jail counted: $(docker exec "$name" cat /lab/counted | tr '\n' ',')"
if [ $works = no ]; then
    docker exec "$name" bash -c 'fail2ban-client status sshd; tail -15 /var/log/fail2ban.log; tail -4 /var/log/auth.log; systemctl --no-pager status fail2ban rsyslog | head -30' 2>&1 | sed "s/^/   $name: /" | cut -c1-220
fi
