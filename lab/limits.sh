#!/bin/bash
# Puts the usual defaults against password guessing on one computer and counts how many visits each
# service takes before it refuses. One visit reads what the service shows and never logs in.
#   fail2ban   its own jails with the defaults (5 failures in 10 minutes, blocked for 10 minutes)
#   sshd       OpenSSH 9.8 and later refuses addresses that leave without logging in
#   MySQL      blocks a host after max_connect_errors interrupted connections (default 100)
# Usage: limits.sh HOST SECONDS-BETWEEN-VISITS VISITS
cd "$(dirname "$0")/.."
host=$1 gap=$2 visits=$3 ip=$(awk -v n="$1" '$2 == n {print $1}' work/hosts)
for port in $(tr , ' ' < lab/ports); do
    timeout 3 bash -c "</dev/tcp/$ip/$port" 2> /dev/null || continue
    (
        good=0 first=
        for i in $(seq "$visits"); do
            if nmap -Pn -n -sT -sV --version-light -p "$port" -oG - "$ip" 2> /dev/null | grep -qE "$port/open/tcp//[^/]+//[^/]"; then
                good=$((good + 1))
            elif [ -z "$first" ]; then first=$i; fi
            sleep "$gap"
        done
        echo "$host port $port, every ${gap}s: $good of $visits visits answered${first:+, first refusal at visit $first}"
    ) &
done
wait
docker exec "$host" bash -c 'command -v fail2ban-client > /dev/null && fail2ban-client banned' 2> /dev/null | sed "s/^/$host fail2ban: /"
