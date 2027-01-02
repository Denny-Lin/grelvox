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
u22-v1      ubuntu:jammy-20220428    20261023 no  third
u22-v2      ubuntu:jammy-20220428    20261129 yes third
u24-v1      ubuntu:noble-20240423    20251202 no  third
u24-v2      ubuntu:noble-20240423    20250208 yes third
d12-v1      debian:bookworm-20230904 20260529 no  third
d12-v2      debian:bookworm-20230904 20230925 yes third
d13-v1      debian:trixie-20250811   20261011 no  third
d13-v2      debian:trixie-20250811   20251216 yes third
u22m-v1     ubuntu:jammy-20220428    20240525 no  third-more
u22m-v2     ubuntu:jammy-20220428    20251119 no  third-more
u24m-v1     ubuntu:noble-20240423    20240924 no  third-more
u24m-v2     ubuntu:noble-20240423    20250220 no  third-more
d12m-v1     debian:bookworm-20230904 20260606 no  third-more
d12m-v2     debian:bookworm-20230904 20260518 no  third-more
d13m-v1     debian:trixie-20250811   20261206 no  third-more
d13m-v2     debian:trixie-20250811   20251217 no  third-more
u22r-v1     ubuntu:jammy-20220428    20241214 no  third-rest
u22r-v2     ubuntu:jammy-20220428    20260825 no  third-rest
u24r-v1     ubuntu:noble-20240423    20260206 no  third-rest
u24r-v2     ubuntu:noble-20240423    20250917 no  third-rest
d12r-v1     debian:bookworm-20230904 20250130 no  third-rest
d12r-v2     debian:bookworm-20230904 20240828 no  third-rest
d13r-v1     debian:trixie-20250811   20251107 no  third-rest
d13r-v2     debian:trixie-20250811   20251022 no  third-rest
u22-w1      ubuntu:jammy-20220428    20240711 no  fourth
u22-w2      ubuntu:jammy-20220428    20260423 yes fourth
u24-w1      ubuntu:noble-20240423    20251023 no  fourth
u24-w2      ubuntu:noble-20240423    20241207 yes fourth
d12-w1      debian:bookworm-20230904 20260412 no  fourth
d12-w2      debian:bookworm-20230904 20250122 yes fourth
d13-w1      debian:trixie-20250811   20260619 no  fourth
d13-w2      debian:trixie-20250811   20261114 yes fourth
u22m-w1     ubuntu:jammy-20220428    20250319 no  fourth-more
u22m-w2     ubuntu:jammy-20220428    20241229 no  fourth-more
u24m-w1     ubuntu:noble-20240423    20260909 no  fourth-more
u24m-w2     ubuntu:noble-20240423    20241011 no  fourth-more
d12m-w1     debian:bookworm-20230904 20261127 no  fourth-more
d12m-w2     debian:bookworm-20230904 20260815 no  fourth-more
d13m-w1     debian:trixie-20250811   20260128 no  fourth-more
d13m-w2     debian:trixie-20250811   20260516 no  fourth-more
u22r-w1     ubuntu:jammy-20220428    20261201 no  fourth-rest
u22r-w2     ubuntu:jammy-20220428    20231206 yes fourth-rest
u24r-w1     ubuntu:noble-20240423    20250220 no  fourth-rest
u24r-w2     ubuntu:noble-20240423    20251104 yes fourth-rest
d12r-w1     debian:bookworm-20230904 20250209 no  fourth-rest
d12r-w2     debian:bookworm-20230904 20240521 yes fourth-rest
d13r-w1     debian:trixie-20250811   20260926 no  fourth-rest
d13r-w2     debian:trixie-20250811   20260430 yes fourth-rest
u22-y1      ubuntu:jammy-20220428    20230614 no  fifth
u22-y2      ubuntu:jammy-20220428    20260522 yes fifth
u24-y1      ubuntu:noble-20240423    20251207 no  fifth
u24-y2      ubuntu:noble-20240423    20241229 yes fifth
d12-y1      debian:bookworm-20230904 20240211 no  fifth
d12-y2      debian:bookworm-20230904 20250418 yes fifth
d13-y1      debian:trixie-20250811   20260501 no  fifth
d13-y2      debian:trixie-20250811   20260315 yes fifth
u22m-y1     ubuntu:jammy-20220428    20250724 no  fifth-more
u22m-y2     ubuntu:jammy-20220428    20231012 no  fifth-more
u24m-y1     ubuntu:noble-20240423    20260926 no  fifth-more
u24m-y2     ubuntu:noble-20240423    20260124 no  fifth-more
d12m-y1     debian:bookworm-20230904 20240713 no  fifth-more
d12m-y2     debian:bookworm-20230904 20250903 no  fifth-more
d13m-y1     debian:trixie-20250811   20260619 no  fifth-more
d13m-y2     debian:trixie-20250811   20251105 no  fifth-more
u22r-y1     ubuntu:jammy-20220428    20241010 no  fifth-rest
u22r-y2     ubuntu:jammy-20220428    20240215 yes fifth-rest
u24r-y1     ubuntu:noble-20240423    20240810 no  fifth-rest
u24r-y2     ubuntu:noble-20240423    20260308 yes fifth-rest
d12r-y1     debian:bookworm-20230904 20241004 no  fifth-rest
d12r-y2     debian:bookworm-20230904 20251023 yes fifth-rest
d13r-y1     debian:trixie-20250811   20260711 no  fifth-rest
d13r-y2     debian:trixie-20250811   20251014 yes fifth-rest
u22-z1      ubuntu:jammy-20220428    20230518 no  sixth
u22-z2      ubuntu:jammy-20220428    20251028 yes sixth
u24-z1      ubuntu:noble-20240423    20241028 no  sixth
u24-z2      ubuntu:noble-20240423    20250509 yes sixth
d12-z1      debian:bookworm-20230904 20241127 no  sixth
d12-z2      debian:bookworm-20230904 20251206 yes sixth
d13-z1      debian:trixie-20250811   20251127 no  sixth
d13-z2      debian:trixie-20250811   20251107 yes sixth
u22m-z1     ubuntu:jammy-20220428    20250529 no  sixth-more
u22m-z2     ubuntu:jammy-20220428    20260902 no  sixth-more
u24m-z1     ubuntu:noble-20240423    20250624 no  sixth-more
u24m-z2     ubuntu:noble-20240423    20250412 no  sixth-more
d12m-z1     debian:bookworm-20230904 20251223 no  sixth-more
d12m-z2     debian:bookworm-20230904 20250901 no  sixth-more
d13m-z1     debian:trixie-20250811   20251207 no  sixth-more
d13m-z2     debian:trixie-20250811   20251224 no  sixth-more
u22r-z1     ubuntu:jammy-20220428    20240807 no  sixth-rest
u22r-z2     ubuntu:jammy-20220428    20231021 yes sixth-rest
u24r-z1     ubuntu:noble-20240423    20260412 no  sixth-rest
u24r-z2     ubuntu:noble-20240423    20260927 yes sixth-rest
d12r-z1     debian:bookworm-20230904 20240102 no  sixth-rest
d12r-z2     debian:bookworm-20230904 20240802 yes sixth-rest
d13r-z1     debian:trixie-20250811   20260611 no  sixth-rest
d13r-z2     debian:trixie-20250811   20260828 yes sixth-rest
u22-q1      ubuntu:jammy-20220428    20230523 no  seventh
u22-q2      ubuntu:jammy-20220428    20240828 yes seventh
u24-q1      ubuntu:noble-20240423    20260510 no  seventh
u24-q2      ubuntu:noble-20240423    20250606 yes seventh
d12-q1      debian:bookworm-20230904 20240605 no  seventh
d12-q2      debian:bookworm-20230904 20260520 yes seventh
d13-q1      debian:trixie-20250811   20251102 no  seventh
d13-q2      debian:trixie-20250811   20260907 yes seventh
u22m-q1     ubuntu:jammy-20220428    20240725 no  seventh-more
u22m-q2     ubuntu:jammy-20220428    20250203 no  seventh-more
u24m-q1     ubuntu:noble-20240423    20251202 no  seventh-more
u24m-q2     ubuntu:noble-20240423    20260131 no  seventh-more
d12m-q1     debian:bookworm-20230904 20260118 no  seventh-more
d12m-q2     debian:bookworm-20230904 20250628 no  seventh-more
d13m-q1     debian:trixie-20250811   20251207 no  seventh-more
d13m-q2     debian:trixie-20250811   20260701 no  seventh-more
u22r-q1     ubuntu:jammy-20220428    20230518 no  seventh-rest
u22r-q2     ubuntu:jammy-20220428    20241013 yes seventh-rest
u24r-q1     ubuntu:noble-20240423    20251214 no  seventh-rest
u24r-q2     ubuntu:noble-20240423    20250823 yes seventh-rest
d12r-q1     debian:bookworm-20230904 20250409 no  seventh-rest
d12r-q2     debian:bookworm-20230904 20240405 yes seventh-rest
d13r-q1     debian:trixie-20250811   20251124 no  seventh-rest
d13r-q2     debian:trixie-20250811   20260716 yes seventh-rest
u22-p1      ubuntu:jammy-20220428    20250717 no  eighth
u22-p2      ubuntu:jammy-20220428    20241229 yes eighth
u24-p1      ubuntu:noble-20240423    20260824 no  eighth
u24-p2      ubuntu:noble-20240423    20241222 yes eighth
d12-p1      debian:bookworm-20230904 20231226 no  eighth
d12-p2      debian:bookworm-20230904 20241226 yes eighth
d13-p1      debian:trixie-20250811   20260315 no  eighth
d13-p2      debian:trixie-20250811   20251205 yes eighth
u22m-p1     ubuntu:jammy-20220428    20250921 no  eighth-more
u22m-p2     ubuntu:jammy-20220428    20260914 no  eighth-more
u24m-p1     ubuntu:noble-20240423    20251010 no  eighth-more
u24m-p2     ubuntu:noble-20240423    20260414 no  eighth-more
d12m-p1     debian:bookworm-20230904 20240723 no  eighth-more
d12m-p2     debian:bookworm-20230904 20251011 no  eighth-more
d13m-p1     debian:trixie-20250811   20260920 no  eighth-more
d13m-p2     debian:trixie-20250811   20261015 no  eighth-more
u22r-p1     ubuntu:jammy-20220428    20231202 no  eighth-rest
u22r-p2     ubuntu:jammy-20220428    20251220 yes eighth-rest
u24r-p1     ubuntu:noble-20240423    20260627 no  eighth-rest
u24r-p2     ubuntu:noble-20240423    20241212 yes eighth-rest
d12r-p1     debian:bookworm-20230904 20260506 no  eighth-rest
d12r-p2     debian:bookworm-20230904 20240914 yes eighth-rest
d13r-p1     debian:trixie-20250811   20260311 no  eighth-rest
d13r-p2     debian:trixie-20250811   20260822 yes eighth-rest
u22r-e1     ubuntu:jammy-20220428    20260510 no  edge-rest
u22r-e2     ubuntu:jammy-20220428    20260610 no  edge-rest
u22r-e3     ubuntu:jammy-20220428    20261120 no  edge-rest
u22r-e4     ubuntu:jammy-20220428    20261205 no  edge-rest
u24r-e1     ubuntu:noble-20240423    20261120 no  edge-rest
u24r-e2     ubuntu:noble-20240423    20261205 no  edge-rest
d13r-e1     debian:trixie-20250811   20261115 no  edge-rest
d13r-e2     debian:trixie-20250811   20261205 no  edge-rest
u26-release ubuntu:resolute-20260421 release  no  ninth
u26-now     ubuntu:resolute-20260421 now      no  ninth
u26-r1      ubuntu:resolute-20260421 20260619 no  ninth
u26-r2      ubuntu:resolute-20260421 20260820 yes ninth
u26-r3      ubuntu:resolute-20260421 20260902 no  ninth
u26-r4      ubuntu:resolute-20260421 20261203 yes ninth
u26m-release ubuntu:resolute-20260421 release  no  ninth-more
u26m-now    ubuntu:resolute-20260421 now      no  ninth-more
u26m-r1     ubuntu:resolute-20260421 20260515 no  ninth-more
u26m-r2     ubuntu:resolute-20260421 20261126 no  ninth-more
u26r-release ubuntu:resolute-20260421 release  no  ninth-rest
u26r-now    ubuntu:resolute-20260421 now      no  ninth-rest
u26r-r1     ubuntu:resolute-20260421 20260716 no  ninth-rest
u26r-r2     ubuntu:resolute-20260421 20260818 yes ninth-rest
u22-b1      ubuntu:jammy-20220428    release  no  maria
u22-b2      ubuntu:jammy-20220428    20240118 no  maria
u22-b3      ubuntu:jammy-20220428    20250330 yes maria
u22-b4      ubuntu:jammy-20220428    now      no  maria
u24-b1      ubuntu:noble-20240423    20241120 no  maria
u26-b1      ubuntu:resolute-20260421 20260710 no  maria
d11-x1      debian:bullseye-20230904 20250801 no  other
u20-x1      ubuntu:focal             now      no  other
d11m-x1     debian:bullseye-20230904 20250801 no  other-more
'
# The computers "exam" and "exam-more" are for a test with computers that the rules of see.py were not made with. The rules for
# programs that hide their version came after that test; "second" has other dates, for a second test with the final rules.
# "third" has days that a random number chose, for the questions that came from reading the fixes.
# "fourth" has new random days, for everything that came after that.
# "fifth" has other random days, for the rules after the faults that "fourth" and a review showed.
# "sixth" has new random days, for the questions that show PHP and Kerberos.
# "seventh" has new random days, for the question that makes rsync name its version.
# "eighth" has new random days, for the time of the last update and for the questions to Unbound and Kerberos.
# "edge" has days just before and after the fixes that Unbound and the administration of Kerberos are asked for.
# "ninth" has Ubuntu 26.04, also on random days.
# "maria" has MariaDB on Ubuntu, where the other computers have MySQL.
# "other" has releases that are not in the patch data: no CVE may be sure or likely there.
# With names or roles as arguments, only those.
[ $# = 0 ] || hosts=$(for n in "$@"; do grep -E "^$n | $n\$" <<< "$hosts"; done)
mkdir -p ../work/truth
docker network inspect lab > /dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 lab > /dev/null
build() {
    local role=${5##*-}  # second-more: the group "second" with the services "more"
    case $role in more | rest | maria) ;; *) role=web ;; esac
    for _ in 1 2 3; do
        docker build --progress plain -t "lab-$1" --build-arg "BASE=$2" --build-arg "STATE=$3" --build-arg "QUIET=$4" --build-arg "ROLE=$role" host > "../work/build-$1.log" 2>&1 && return
        sleep 10
    done
    echo "$1" >> ../work/not-built; echo "NOT BUILT: $1"; tail -15 "../work/build-$1.log"
}
export -f build
rm -f ../work/not-built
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
    # RabbitMQ needs minutes to start. A list from before that lacks its ports, and nobody would miss what is not found there.
    docker exec "$name" timeout 300 systemctl is-system-running --wait > /dev/null 2>&1 || true
    # It ends in the same way if it waited in vain, if a service failed, or on old systems, which do not know --wait.
    case $(docker exec "$name" systemctl is-system-running 2> /dev/null) in running | degraded) ;; *)
        echo "$name" >> ../work/not-built; echo "NOT BUILT: $name did not finish its start" ;;
    esac
    # A part of the list is as bad as none: tests/truth.py takes from it what should be found.
    if ! sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$name")" -n ss -Hltnup > "../work/listening-$name" || [ ! -s "../work/listening-$name" ]; then
        rm -f "../work/listening-$name"; echo "$name" >> ../work/not-built; echo "NOT BUILT: the open ports of $name are not known"
    fi
    docker exec -i "$name" bash < dates.sh > "../work/dates-$name" 2> /dev/null || true
    open=; for p in $(tr , ' ' < ports); do timeout 2 bash -c "</dev/tcp/$ip/$p" 2>/dev/null && open="$open $p"; done
    echo "$ip $name open:$open"
    docker exec "$name" sh -c 'command -v systemctl > /dev/null && systemctl --failed --no-legend --plain | cut -c1-90' || true
done < ../work/hosts
