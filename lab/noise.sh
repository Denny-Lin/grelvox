#!/bin/bash
# Asks each open port of one computer once, as ask.py does, and counts what that leaves in its logs: all
# lines, and lines that look like a warning or an error. Usage: noise.sh HOST
cd "$(dirname "$0")/.."
host=$1 ip=$(awk -v n="$1" '$2 == n {print $1}' work/hosts)
echo "$ip $host" > "work/one-$host"
docker exec "$host" journalctl --version > /dev/null 2>&1 || exit 0
logs() { docker exec "$host" bash -c 'journalctl -q --no-pager -o cat --since "@'"$1"'"'; }
for port in $(tr , ' ' < lab/ports); do
    timeout 2 bash -c "</dev/tcp/$ip/$port" 2> /dev/null || continue
    sleep 2
    since=$(date +%s)
    echo "$port" > "work/port-$host"; echo 9 > "work/udp-$host"
    python3 lab/ask.py "work/one-$host" "work/port-$host" "work/udp-$host" > /dev/null
    sleep 2
    text=$(logs "$since")
    echo "$host $port: $(grep -c . <<< "$text") lines in the journal, $(grep -ciE 'error|warn|fail|invalid|refused|denied|attack|abuse|illegal' <<< "$text") look like a warning: $(grep -iE 'error|warn|fail|invalid|refused|denied|attack|abuse|illegal' <<< "$text" | head -1 | cut -c1-140)"
done
rm -f "work/one-$host" "work/port-$host" "work/udp-$host"
