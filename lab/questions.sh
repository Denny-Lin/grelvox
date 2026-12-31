#!/bin/bash
# Which questions to an SSH server does fail2ban count, with its normal and its aggressive filter?
# "methods" asks which logins are allowed, with an invented name and without a password. It is here to show
# that the count works: it must be counted, the others should not. Also shows whether the server itself starts to refuse (OpenSSH 9.8 and later).
cd "$(dirname "$0")/.."
host=$1 ip=$(awk -v n="$1" '$2 == n {print $1}' work/hosts)
docker exec "$host" bash -c 'apt-get -qq update; apt-get -qq -y install --no-install-recommends fail2ban > /dev/null' 2> /dev/null
banner() { timeout 5 bash -c "exec 3<>/dev/tcp/$ip/22; head -1 <&3 | grep -q SSH"; }
polite() { timeout 5 bash -c "exec 3<>/dev/tcp/$ip/22; echo SSH-2.0-OpenSSH_9.9 >&3; head -1 <&3 | grep -q SSH"; }
keys() { ssh-keyscan -T 5 -t ed25519 "$ip" 2>/dev/null | grep -q ed25519; }
methods() { ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none "nobodyhere@$ip" true 2>&1 | grep -q 'Permission denied'; }
version() { nmap -Pn -n -sV -p 22 "$ip" | grep -q '^22.*OpenSSH'; }
for q in banner polite keys methods version; do
    for gap in 0 3; do
        docker exec "$host" truncate -s 0 /var/log/auth.log
        ok=0; for _ in $(seq 12); do $q && ok=$((ok + 1)); sleep $gap; done
        out="$host $q, 12 times, ${gap}s apart: $ok answered"
        for mode in normal aggressive; do
            hits=$(docker exec "$host" fail2ban-regex /var/log/auth.log "sshd[mode=$mode]" 2>&1 | sed -n 's/^Failregex: \([0-9]*\) total/\1/p')
            out="$out, fail2ban $mode counts ${hits:-?}"
        done
        echo "$out"
        docker exec "$host" cat /var/log/auth.log | grep sshd | sed 's/^.*sshd[^:]*: //; s/port [0-9]*/port N/' | sort | uniq -c | sort -rn | head -3 | sed 's/^/      /'
        sleep 15
    done
done
