"""Programs that do not come from the distribution must never count as its packages.

  python3 lab/test_see.py PATCHES
"""
import base64
import json
import sys

import see

HTTP = b"HTTP/1.1 200 OK\r\n"
UBUNTU, DEBIAN12, DEBIAN13 = (b"SSH-2.0-OpenSSH_%s\r\n" % v for v in (b"8.9p1 Ubuntu-3ubuntu0.1", b"9.2p1 Debian-2+deb12u3", b"10.0p2 Debian-7"))
# The start of the answer of Samba 4.15.5: the version 6.1 (build 0, revision 15) and then the names
SAMBA = b"NTLMSSP\0\2\0\0\0" + bytes(36) + b"\6\1\0\0\0\0\0\x0f" + b"\2\0\2\0A\0\4\0\2\0\0\0\3\0\2\0a\0"


def http(server, more=b""):
    return HTTP + b"Server: " + server + b"\r\n" + more


def main():
    patches = json.load(open(sys.argv[1]))
    stamp, version = max((int(d), v) for d, v in patches["jammy"]["apache2"]["dates"].items())
    import email.utils
    date = b"Last-Modified: " + email.utils.formatdate(stamp, usegmt=True).encode() + b"\r\n"
    both = b"Last-Modified: Fri, 04 Oct 2024 15:21:08 GMT\r\n"  # the packages of Debian 11 and of Debian 12 have this date
    good = [  # answers by port, port and source that must be exact
        ({22: UBUNTU}, 22, "openssh"), ({22: DEBIAN12}, 22, "openssh"), ({22: DEBIAN13}, 22, "openssh"),
        ({22: b"SSH-2.0-OpenSSH_8.9p1\r\n", 80: http(b"Apache", date)}, 80, "apache2"),
        ({22: DEBIAN12, 80: HTTP + b"\r\n2BAB\r\n<!DOCTYPE HTML>\n<html><head><title>Statistics Report for HAProxy</title>\n<a>HAProxy version 2.6.12-1+deb12u1, released"}, 80, "haproxy"),
    ]
    _, build = max((v, n) for n, v in patches["jammy"]["redis"]["built"].items())
    info = b"$99\r\n# Server\r\nredis_version:6.0.16\r\nredis_build_id:%s\r\n"
    good.append(({22: UBUNTU, 6379: info % build.encode()}, 6379, "redis"))
    bad = [  # answers by port, port and source that must not be exact and must have no sure CVE
        ({22: DEBIAN12, 3306: b"J\0\0\0\n5.5.5-10.11.3-MariaDB-1:10.11.3+maria~deb12\0"}, 3306, "mariadb"),
        ({22: DEBIAN13, 3306: b"J\0\0\0\n11.8.2-MariaDB-ubu2404\0"}, 3306, "mariadb"),
        ({22: UBUNTU, 3306: b"J\0\0\0\n8.0.36-28\0"}, 3306, "mysql-8.0"), ({22: UBUNTU, 3306: b"J\0\0\0\n8.0.42\0"}, 3306, "mysql-8.0"),
        ({22: b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n"}, 22, "openssh"), ({22: b"SSH-2.0-OpenSSH_9.9p1 Debian-3\r\n"}, 22, "openssh"),
        ({22: b"SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3\r\n"}, 22, "openssh"),
        ({22: UBUNTU, 80: HTTP + b"X-Powered-By: PHP/8.1.29-1+ubuntu22.04.1+deb.sury.org+1\r\n"}, 80, "php8.1"),
        ({22: UBUNTU, 80: http(b"nginx", date)}, 80, "apache2"), ({22: UBUNTU, 80: http(b"Apache", b"Age: 9\r\n" + date)}, 80, "apache2"),
        ({22: DEBIAN13, 80: http(b"Apache/2.4.65 (Rocky Linux)")}, 80, "apache2"), ({22: UBUNTU, 6379: b"redis_version:6.0.16\r\n"}, 6379, "redis"),
        ({22: UBUNTU, 6379: info % b"0123456789abcdef"}, 6379, "redis"), ({6379: info % build.encode()}, 6379, "redis"), ({22: DEBIAN12, 6379: info % build.encode()}, 6379, "redis"),
        ({22: UBUNTU, 6379: info.replace(b"6.0.16", b"7.4.1") % build.encode()}, 6379, "redis"),
        ({22: UBUNTU, 80: http(b"Apache/2.4.52")}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n", 80: http(b"Apache/2.4.62 (Debian)")}, 80, "apache2"), ({80: http(b"Apache/2.4.62 (Debian)")}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.7\r\n", 80: http(b"Apache/2.4.62 (Amazon Linux)", b"\r\nPackages for Debian")}, 80, "apache2"),
        ({80: http(b"Apache/2.4.62 (Unix)", b"\r\nPackages for Debian")}, 80, "apache2"), ({22: DEBIAN13, 80: http(b"Apache/2.4.65 (Unix)")}, 80, "apache2"),
        ({80: http(b"nginx", b"\r\n<p>X-Powered-By: PHP/8.1.2-1ubuntu2")}, 80, "php8.1"), ({22: DEBIAN12, 80: http(b"nginx", b"\r\n<p>HAProxy version 2.6.12-1+deb12u1")}, 80, "haproxy"),
        ({22: UBUNTU, 80: b"HTTP/1.0 200 OK\nServer: x\n\n<pre>X-Powered-By: PHP/8.1.2-1ubuntu2.14"}, 80, "php8.1"), ({22: UBUNTU, 80: b"<html>\nX-Powered-By: PHP/8.1.2-1ubuntu2.14"}, 80, "php8.1"),
        ({22: DEBIAN12, 80: HTTP + b"\r\n<!DOCTYPE HTML>\n<html><head><title>Statistics Report for HAProxy explained</title>HAProxy version 2.6.12-1+deb12u1"}, 80, "haproxy"),
        ({22: UBUNTU, 80: http(b"Apache", b"via: 1.1 x\r\n" + date)}, 80, "apache2"), ({3306: b"J\0\0\0\n5.5.5-10.11.3-MariaDB-1\0", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: UBUNTU, 80: http(b"Apache", b"\r\n" + date)}, 80, "apache2"), ({22: b"SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3\r\n", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_10.0p2 Debian-8\r\n", 80: http(b"Apache/2.4.65 (Debian)")}, 80, "apache2"),
        ({80: http(b"Apache", date)}, 80, "apache2"), ({22: b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u5\r\n", 80: http(b"Apache/2.4.62 (Debian)", both)}, 80, "apache2"),
        ({22: b"SSH-2.0-OpenSSH_8.4p1\r\n", 80: http(b"Apache", both)}, 80, "apache2"),
        ({22: DEBIAN12, 80: http(b"Apache/2.4.57 (Debian)", b"X-Powered-By: PHP/8.2.7\r\n")}, 80, "php8.2"),
    ]
    hidden = [  # answers by port, port and source of a program that hides its version, and whether the system is known
        ({22: UBUNTU, 873: b"@RSYNCD: 31.0\n"}, 873, "rsync", True), ({873: b"@RSYNCD: 31.0\n"}, 873, "rsync", False),
        ({22: b"SSH-2.0-OpenSSH_8.7\r\n", 873: b"@RSYNCD: 31.0\n"}, 873, "rsync", False), ({22: UBUNTU, 445: SAMBA}, 445, "samba", True), ({445: SAMBA}, 445, "samba", False), ({22: UBUNTU, 143: b"* OK Dovecot ready.\r\n"}, 143, "dovecot", True),
        ({22: UBUNTU, 873: b"@RSYNCD: 32.0 sha512\n"}, 873, "rsync", True),  # an update of 3.2.7 brought it to some releases
        ({22: UBUNTU, 80: http(b"nginx")}, 80, "nginx", True), ({22: UBUNTU, 80: http(b"Apache/2.4.65 (Rocky Linux)")}, 80, "nginx", False),
    ]
    wrong = 0
    for answers, port, source, known in hidden:
        raw = [{"ip": "a", "port": p, "kind": "tcp", "question": "", "answers": [base64.b64encode(t).decode()]} for p, t in answers.items()]
        said = see.read(raw, patches).get(("a", port, source))
        fine = (said is not None and said["kind"] == "release" and not said["open"]) if known else said is None
        wrong += not fine
        print("ok   " if fine else "WRONG", source, said and (said["kind"], len(said["likely"]), len(said["maybe"])), list(answers.values())[-1][:60])
    for cases, wanted in ((good, True), (bad, False)):
        for answers, port, source in cases:
            raw = [{"ip": "a", "port": p, "kind": "tcp", "question": "", "answers": [base64.b64encode(t).decode()]} for p, t in answers.items()]
            said = see.read(raw, patches).get(("a", port, source), {"kind": "none", "open": set(), "likely": set(), "system": None})
            exact = said["kind"] == "exact"
            fine = exact if wanted else not exact and not said["open"]
            if not wanted and not any(a in (UBUNTU, DEBIAN12, DEBIAN13) for a in answers.values()):
                fine = fine and not said["likely"]  # nothing proves the release
            wrong += not fine
            print("ok   " if fine else "WRONG", source, said["kind"], said["system"], len(said["open"]), list(answers.values())[-1][:60])
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
