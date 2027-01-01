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
u22-t1      ubuntu:jammy-20220428    20230620 no  exam
u22-t2      ubuntu:jammy-20220428    20250610 yes exam
u24-t1      ubuntu:noble-20240423    20240905 yes exam
u24-t2      ubuntu:noble-20240423    20260320 no  exam
d12-t1      debian:bookworm-20230904 20240215 yes exam
d12-t2      debian:bookworm-20230904 20250715 no  exam
d13-t1      debian:trixie-20250811   20260210 yes exam
u22m-t1     ubuntu:jammy-20220428    20240610 no  exam-more
u24m-t1     ubuntu:noble-20240423    20250820 no  exam-more
d12m-t1     debian:bookworm-20230904 20241120 no  exam-more
d13m-t1     debian:trixie-20250811   20260505 no  exam-more
u22-s1      ubuntu:jammy-20220428    20231105 no  second
u22-s2      ubuntu:jammy-20220428    20260115 yes second
u24-s1      ubuntu:noble-20240423    20250125 no  second
u24-s2      ubuntu:noble-20240423    20250915 yes second
d12-s1      debian:bookworm-20230904 20240601 no  second
d12-s2      debian:bookworm-20230904 20260205 yes second
d13-s1      debian:trixie-20250811   20251115 no  second
u22m-s1     ubuntu:jammy-20220428    20230801 no  second-more
u22m-s2     ubuntu:jammy-20220428    20250301 no  second-more
u24m-s1     ubuntu:noble-20240423    20241010 no  second-more
d12m-s1     debian:bookworm-20230904 20240320 no  second-more
d12m-s2     debian:bookworm-20230904 20250910 no  second-more
d13m-s1     debian:trixie-20250811   20251120 no  second-more
u22r-s1     ubuntu:jammy-20220428    20240215 no  second-rest
u24r-s1     ubuntu:noble-20240423    20250601 no  second-rest
d12r-s1     debian:bookworm-20230904 20250110 no  second-rest
d13r-s1     debian:trixie-20250811   20260110 no  second-rest
d11-x1      debian:bullseye          now      no  other
u20-x1      ubuntu:focal             now      no  other
d11m-x1     debian:bullseye          now      no  other-more
u20m-x1     ubuntu:focal             now      no  other-more
'
# The computers "exam" and "exam-more" are for a test with computers that the rules of see.py were not made with. The rules for
# programs that hide their version came after that test; "second" has other dates, for a second test with the final rules.
# "other" has releases that are not in the patch data: no CVE may be sure or likely there.
# With names or roles as arguments, only those.
[ $# = 0 ] || hosts=$(for n in "$@"; do grep -E "^$n | $n\$" <<< "$hosts"; done)
mkdir -p ../work/truth
docker network inspect lab > /dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 lab > /dev/null
build() {
    for _ in 1 2 3; do
        docker build --progress plain -t "lab-$1" --build-arg "BASE=$2" --build-arg "STATE=$3" --build-arg "QUIET=$4" --build-arg "ROLE=$(sed -E "s/^(exam|second|other)$/web/; s/^(exam|second|other)-//" <<< "$5")" host > "../work/build-$1.log" 2>&1 && return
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
    docker run -d --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --name "$name" --network lab --ip "172.30.0.$n" "lab-$name" > /dev/null
    echo "172.30.0.$n $name" >> ../work/hosts
done <<< "$hosts"
while read -r ip name; do
    for _ in $(seq 240); do docker exec "$name" test -e /lab/ready && break; sleep 1; done
    docker cp -q "$name:/lab/packages" "../work/truth/$name"
    # On Rocky the packages themselves name the CVEs that they fix.
    docker exec "$name" sh -c 'command -v rpm > /dev/null && rpm -qa --changelog | grep -oE "CVE-[0-9]+-[0-9]+" | sort -u' > "../work/fixed-$name" || rm -f "../work/fixed-$name"
    docker cp -q "$name:/lab/skipped" "../work/skipped-$name" 2> /dev/null || true
    sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$name")" -n ss -Hltnup > "../work/listening-$name" || true
    docker exec -i "$name" bash < dates.sh > "../work/dates-$name" 2> /dev/null || true
    open=; for p in $(tr , ' ' < ports); do timeout 2 bash -c "</dev/tcp/$ip/$p" 2>/dev/null && open="$open $p"; done
    echo "$ip $name open:$open"
    docker exec "$name" sh -c 'command -v systemctl > /dev/null && systemctl --failed --no-legend --plain | cut -c1-90' || true
done < ../work/hosts
