#!/bin/bash
# Builds and starts the computers of the lab. One line is: name, image, packages, hides its versions
set -euo pipefail
cd "$(dirname "$0")"
hosts='
u22-release ubuntu:jammy-20220428    release  no
u22-2024    ubuntu:jammy-20220428    20240301 no
u22-now     ubuntu:jammy-20220428    now      no
u22-relhide ubuntu:jammy-20220428    release  yes
u22-nowhide ubuntu:jammy-20220428    now      yes
u24-release ubuntu:noble-20240423    release  no
u24-now     ubuntu:noble-20240423    now      no
d12-2023    debian:bookworm-20230904 20230904 no
d12-2024    debian:bookworm-20230904 20240901 no
d12-now     debian:bookworm-20230904 now      no
d13-2025    debian:trixie-20250811   20250901 no
d13-now     debian:trixie-20250811   now      no
r9-now      rockylinux:9             now      no
'
mkdir -p ../work/truth
docker network inspect lab > /dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 lab > /dev/null
build() {
    for _ in 1 2 3; do
        docker build -q -t "lab-$1" --build-arg "BASE=$2" --build-arg "STATE=$3" --build-arg "QUIET=$4" host > /dev/null 2> "../work/build-$1.log" && return
        sleep 10
    done
    echo "NOT BUILT: $1"; tail -15 "../work/build-$1.log"
}
export -f build
echo "$hosts" | sed '/^$/d' | xargs -P 5 -L 1 bash -c 'build "$@"' _
n=10
: > ../work/hosts
while read -r name _; do
    [ -n "$name" ] || continue
    n=$((n + 1))
    docker image inspect "lab-$name" > /dev/null 2>&1 || continue
    docker run -d --name "$name" --network lab --ip "172.30.0.$n" "lab-$name" > /dev/null
    echo "172.30.0.$n $name" >> ../work/hosts
done <<< "$hosts"
while read -r ip name; do
    for _ in $(seq 90); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
    docker cp -q "$name:/lab/packages" "../work/truth/$name"
    open=; for p in 21 22 53 80 3306 8080; do timeout 2 bash -c "</dev/tcp/$ip/$p" 2>/dev/null && open="$open $p"; done
    echo "$ip $name open:$open"
done < ../work/hosts
