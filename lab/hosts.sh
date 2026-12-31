#!/bin/bash
# Builds and starts the computers of the lab. One line is: name, image, packages, hides its versions, services
set -euo pipefail
cd "$(dirname "$0")"
hosts='
u22-release ubuntu:jammy-20220428    release  no  web
u22-2024    ubuntu:jammy-20220428    20240301 no  web
u22-now     ubuntu:jammy-20220428    now      no  web
u22-relhide ubuntu:jammy-20220428    release  yes web
u22-nowhide ubuntu:jammy-20220428    now      yes web
u24-release ubuntu:noble-20240423    release  no  web
u24-now     ubuntu:noble-20240423    now      no  web
d12-2023    debian:bookworm-20230904 20230904 no  web
d12-2024    debian:bookworm-20230904 20240901 no  web
d12-now     debian:bookworm-20230904 now      no  web
d13-2025    debian:trixie-20250811   20250901 no  web
d13-now     debian:trixie-20250811   now      no  web
r9-now      rockylinux:9             now      no  web
u22m-release ubuntu:jammy-20220428   release  no  more
u22m-now    ubuntu:jammy-20220428    now      no  more
u24m-release ubuntu:noble-20240423   release  no  more
u24m-now    ubuntu:noble-20240423    now      no  more
d12m-2023   debian:bookworm-20230904 20230904 no  more
d12m-now    debian:bookworm-20230904 now      no  more
d13m-now    debian:trixie-20250811   now      no  more
u22r-release ubuntu:jammy-20220428   release  no  rest
u22r-now    ubuntu:jammy-20220428    now      no  rest
u24r-release ubuntu:noble-20240423   release  no  rest
u24r-now    ubuntu:noble-20240423    now      no  rest
d12r-2023   debian:bookworm-20230904 20230904 no  rest
d12r-now    debian:bookworm-20230904 now      no  rest
d13r-now    debian:trixie-20250811   now      no  rest
'
# With names or roles as arguments, only those.
[ $# = 0 ] || hosts=$(for n in "$@"; do grep -E "^$n | $n\$" <<< "$hosts"; done)
mkdir -p ../work/truth
docker network inspect lab > /dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 lab > /dev/null
build() {
    for _ in 1 2 3; do
        docker build -q -t "lab-$1" --build-arg "BASE=$2" --build-arg "STATE=$3" --build-arg "QUIET=$4" --build-arg "ROLE=$5" host > /dev/null 2> "../work/build-$1.log" && return
        sleep 10
    done
    echo "NOT BUILT: $1"; tail -15 "../work/build-$1.log"
}
export -f build
echo "$hosts" | sed '/^$/d' | xargs -P 5 -L 1 bash -c 'build "$@"' _
n=10
: > ../work/hosts
while read -r name _ _ _ role; do
    [ -n "$name" ] || continue
    n=$((n + 1))
    docker image inspect "lab-$name" > /dev/null 2>&1 || continue
    options=; [ "$role" = rest ] && options="--privileged --tmpfs /run --tmpfs /run/lock"
    docker run -d $options --name "$name" --network lab --ip "172.30.0.$n" "lab-$name" > /dev/null
    echo "172.30.0.$n $name" >> ../work/hosts
done <<< "$hosts"
while read -r ip name; do
    for _ in $(seq 240); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
    docker cp -q "$name:/lab/packages" "../work/truth/$name"
    docker cp -q "$name:/lab/skipped" "../work/skipped-$name" 2> /dev/null || true
    sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$name")" -n ss -Hltnup > "../work/listening-$name" || true
    open=; for p in $(tr , ' ' < ports); do timeout 2 bash -c "</dev/tcp/$ip/$p" 2>/dev/null && open="$open $p"; done
    echo "$ip $name open:$open"
    docker logs "$name" 2>&1 | grep -a 'service .* failed' || true
    docker exec "$name" sh -c 'command -v systemctl > /dev/null && systemctl --failed --no-legend --plain | cut -c1-90' || true
done < ../work/hosts
