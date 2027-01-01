#!/bin/bash
# Lets the program look at computers with common guards in front: fail2ban, CrowdSec with sshguard, and a firewall
# that drops everything but two ports. Usage: guards.sh IMAGE DATA (after lab/hosts.sh IMAGE, as in program.yml)
cd "$(dirname "$0")/.."
image=$1 data=$2
look() { ./grelvox --data "$data" --level "$1" -v -p "$(cat lab/ports),$(cat lab/ports-udp)" "$2" > "work/guards-$2-$1"; echo "   level $1 ends with $?: $(tail -1 "work/guards-$2-$1")"; grep 'NOT FINISHED' "work/guards-$2-$1" | sort -u; }
failures() { docker exec "$1" bash -c 'for j in $(fail2ban-client status | sed -n "s/.*Jail list:[[:space:]]*//p" | tr -d ,); do fail2ban-client status $j | sed -n "s/.*Total failed:[[:space:]]*/$j /p; s/.*Banned IP list:[[:space:]]*/   banned: /p"; done' | tr '\n' ' '; }

bash lab/guard.sh "$image" "$image-f2b" 172.30.0.101 normal
for level in 1 2; do
    echo "== fail2ban before: $(failures "$image-f2b")"; look $level 172.30.0.101; sleep 10
    after=$(failures "$image-f2b"); echo "   after: $after"
    grep -q '172\.30\.0\.1 \|172\.30\.0\.1$' <<< "$after" && echo "WRONG: fail2ban blocks us on level $level"
done

echo "== CrowdSec and sshguard"
ASK="./grelvox -q --data $data -p $(cat lab/ports),$(cat lab/ports-udp) 172.30.0.102" bash lab/others.sh "$image" 172.30.0.102

# The firewall writes down each port that it dropped. 15 of them are enough for a block by CrowdSec.
docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --name "$image-wall" --network lab --ip 172.30.0.103 "lab-$image" > /dev/null
for _ in $(seq 120); do docker exec "$image-wall" test -e /lab/ready && break; sleep 1; done
wall() { sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$image-wall")" -n nft "$@"; }
for level in 1 2; do
    wall flush ruleset
    wall -f - <<'END'
table inet wall {
    set tcp_seen { type inet_service; flags dynamic; size 65535; }
    set udp_seen { type inet_service; flags dynamic; size 65535; }
    chain in {
        type filter hook input priority 0; policy drop;
        iif lo accept
        ct state established,related accept
        tcp dport { 22, 80 } accept
        meta l4proto tcp add @tcp_seen { tcp dport }
        meta l4proto udp add @udp_seen { udp dport }
    }
}
END
    echo "== a firewall that drops"; time look $level 172.30.0.103
    seen=$(for s in tcp udp; do wall -j list set inet wall ${s}_seen | python3 -c 'import json, sys; print(len([x for e in json.load(sys.stdin)["nftables"] if "set" in e for x in e["set"].get("elem", [])]))'; done | paste -sd+ | bc)
    echo "   ports that it dropped: $seen"
    [ $level = 1 ] && [ "$seen" -gt 14 ] && echo "WRONG: too many dropped ports on level 1"
done
true
