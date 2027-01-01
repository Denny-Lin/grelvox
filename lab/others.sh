#!/bin/bash
# Asks all questions of ask.py to a computer that CrowdSec and sshguard watch, once and then 12 more times,
# and shows whom they would block. Usage: others.sh IMAGE IP
cd "$(dirname "$0")/.."
image=$1 ip=$2 name=$1-others
docker build -q -t "lab-$name" - > /dev/null <<END || exit 0
FROM lab-$image
RUN apt-get -qq update && for p in crowdsec sshguard nftables iptables; do apt-get -qq -y install --no-install-recommends \$p > /dev/null || echo "no package \$p"; done; rm -f /lab/ready; \
  cscli hub update; cscli parsers remove --force crowdsecurity/whitelists; cscli collections install crowdsecurity/linux crowdsecurity/sshd crowdsecurity/apache2 crowdsecurity/nginx crowdsecurity/mysql crowdsecurity/mariadb crowdsecurity/postfix crowdsecurity/dovecot crowdsecurity/vsftpd crowdsecurity/base-http-scenarios crowdsecurity/smb crowdsecurity/proftpd; \
  cscli parsers remove --force crowdsecurity/whitelists; rm -f /etc/crowdsec/parsers/s02-enrich/whitelists.yaml; sed -i 's/127.0.0.1:8080/127.0.0.1:8099/' /etc/crowdsec/config.yaml /etc/crowdsec/local_api_credentials.yaml; mkdir -p /etc/crowdsec/acquis.d; printf 'filenames: [/var/log/auth.log, /var/log/syslog, /var/log/mail.log]\nlabels: {type: syslog}\n---\nfilenames: [/var/log/apache2/access.log, /var/log/apache2/error.log]\nlabels: {type: apache2}\n---\nfilenames: [/var/log/nginx/access.log, /var/log/nginx/error.log]\nlabels: {type: nginx}\n---\nfilenames: [/var/log/vsftpd.log]\nlabels: {type: vsftpd}\n' > /etc/crowdsec/acquis.d/lab.yaml; \
  touch /var/log/auth.log /var/log/syslog /var/log/mail.log /var/log/vsftpd.log; systemctl enable crowdsec sshguard; true
END
docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --name "$name" --network lab --ip "$ip" "lab-$name" > /dev/null
for _ in $(seq 120); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
state() {
    echo "$name, $1"
    echo "  CrowdSec alerts:"; docker exec "$name" cscli alerts list -o raw 2>&1 | cut -c1-160 | sed 's/^/    /'
    echo "  sshguard:"; docker exec "$name" journalctl -q --no-pager -o cat -u sshguard 2>&1 | grep -E 'Attack|Block' | sort | uniq -c | tail -8 | cut -c1-160 | sed 's/^/    /'
}
echo "$ip $name" > "work/one-$name"
python3 lab/ask.py "work/one-$name" lab/ports lab/ports-udp --slow > /dev/null; sleep 15
state "all questions once"
for _ in $(seq 12); do python3 lab/ask.py "work/one-$name" lab/ports lab/ports-udp --slow > /dev/null; done; sleep 15
state "all questions 13 times without a pause"
# Both must react to made-up failed logins, also of our own address, or the silence above means nothing.
for from in 203.0.113.7 172.30.0.1; do
    for i in $(seq 8); do docker exec "$name" logger -p auth.info -t 'sshd[99]' "Failed password for invalid user root$i from $from port 4000$i ssh2"; done
done; sleep 15
state "after made-up failed logins of 203.0.113.7 and of our address 172.30.0.1"
docker exec "$name" cscli parsers list -o raw 2>&1 | grep -i white
docker exec "$name" cscli metrics 2>&1 | head -20 | cut -c1-150
