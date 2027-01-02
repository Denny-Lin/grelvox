"""One answer for each rule in see.py that names a program, as real servers send them, shortened. lab/test_see.py looks
whether the rule finds the program in it, and a new rule without an example is a fault."""

import base64
import re

import see
from ask import UDP

WEB = b"HTTP/1.1 200 OK\r\n"
DNS = b"\0\0\x01\0\x01\0\0\0\0\x07version\x04bind\0\0\x10\0\x03\xc0\x0c\0\x10\0\x03\0\0\0\0\0%c%c"
PAGE = WEB + b"Content-Type: text/plain; version=0.0.4\r\n\r\n# HELP go_goroutines x\n"
EXAMPLES = [  # port, question, program, the version that the rule finds (None: it only finds the program), answers
    (2222, "banner", "openssh", "8.9p1", b"A notice\r\nSSH-2.0-OpenSSH_8.9p1\r\n"),
    (2200, "banner", "openssh", "8.9p1", b"SSH-2.0-OpenSSH_8.9p1\r\n"),
    (2200, "banner", "openssh", "8.9p1 Ubuntu-3ubuntu0.1", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"),
    (2222, "banner", "dropbear", "2020.81", b"SSH-2.0-dropbear_2020.81\r\n\0\0\x01\xfc\x08\x14"),
    (5302, "version", "pdns", "4.5.3", DNS % (36, 35) + b"PowerDNS Authoritative Server 4.5.3"),
    (53, "version", "dnsmasq", "2.86", DNS % (13, 12) + b"dnsmasq-2.86"),
    (
        53,
        "version",
        "pdns-recursor",
        "4.6.0",
        DNS % (72, 71) + b"PowerDNS Recursor 4.6.0 (built Mar 25 2022 12:30:24 by buildd@localhost)",
    ),
    (53, "version", "nsd", "4.3.9", DNS % (10, 9) + b"NSD 4.3.9"),
    (80, "http /", "lighttpd", "1.4.63", WEB + b"Server: lighttpd/1.4.63\r\n\r\n"),
    (631, "http /", "cups", "2.4", WEB + b"Server: CUPS/2.4 IPP/2.1\r\n\r\n"),
    (8000, "http /status-json.xsl", "icecast2", "2.4.4", b"HTTP/1.0 200 OK\r\nServer: Icecast 2.4.4\r\n\r\n"),
    (8888, "http /", "tinyproxy", "1.11.0", b"HTTP/1.0 200 OK\r\nVia: 1.1 tinyproxy (tinyproxy/1.11.0)\r\n\r\n"),
    (8118, "http /", "privoxy", "3.0.33", b"HTTP/1.1 503 x\r\nProxy-Agent: Privoxy/3.0.33\r\n\r\n"),
    (
        8118,
        "http http://config.privoxy.org/",
        "privoxy",
        None,
        WEB + b"\r\n<html>\n\n<head>\n  <title>Privoxy@a</title>",
    ),
    (8200, "http /", "minidlna", "1.3.0", WEB + b"Server: Ubuntu DLNADOC/1.50 UPnP/1.0 MiniDLNA/1.3.0\r\n\r\n"),
    (
        8086,
        "http /ping",
        "influxdb",
        "1.6.7",
        b"HTTP/1.1 204 No Content\r\nX-Influxdb-Build: OSS\r\nX-Influxdb-Version: 1.6.7~rc0\r\n\r\n",
    ),
    (2379, "http /version", "etcd", "3.3.25", WEB + b'\r\n{"etcdserver":"3.3.25","etcdcluster":"3.3.0"}'),
    (
        9100,
        "http /metrics",
        "prometheus-node-exporter",
        "1.3.1-1",
        PAGE
        + b'node_exporter_build_info{branch="debian/sid",goversion="go1.17.3",revision="1.3.1-1",version="1.3.1"} 1\n',
    ),
    (
        9100,
        "http /metrics",
        "prometheus-node-exporter",
        "1.3.1",
        PAGE + b'node_exporter_build_info{branch="HEAD",goversion="go1.17.3",version="1.3.1"} 1\n',
    ),
    (
        9090,
        "http /version",
        "prometheus",
        "2.31.2+ds1-1ubuntu1",
        WEB + b'\r\n{"version":"2.31.2+ds1","revision":"2.31.2+ds1-1ubuntu1","branch":"debian/sid"}',
    ),
    (
        9090,
        "http /version",
        "prometheus",
        "2.45.3+ds-2ubuntu0.9",
        WEB + b'\r\n{"version":"2.45.3+ds","revision":"2.45.3+ds-2ubuntu0.9","branch":"debian/sid"}',
    ),
    (
        9090,
        "http /version",
        "prometheus",
        "2.31.2",
        WEB + b'\r\n{"version":"2.31.2","revision":"411021ada9ab41095923b8d2df9365b632fd40c3","branch":"HEAD"}',
    ),
    (
        161,
        "sysdescr",
        "net-snmp",
        "5.9.1",
        b"0\x13\x06\n+\x06\x01\x04\x01\x8fed\x02\0\x04\x055.9.10'\x06\x0b+\x06\x01\x02\x01\x19\x06\x03\x01\x02\x01",
    ),
    (5666, "version", "nagios-nrpe", "4.0.3", b"", b"\0\x02\0\x02X\x83hQ\0\0NRPE v4.0.3\0\0\0"),
    (
        783,
        "headers",
        "spamassassin",
        "3.4.6",
        b"SPAMD/1.1 0 EX_OK\r\n\r\nX-Spam-Checker-Version: SpamAssassin 3.4.6 (2021-04-09) on a",
    ),
    (3551, "status", "apcupsd", "3.14.14", b"\0\x28VERSION  : 3.14.14 (31 May 2016) debian\n"),
    (9092, "http /", "transmission", "3.00", WEB + b"Server: Transmission 3.00\r\n\r\n"),
    (9092, "http /transmission/rpc", "transmission", None, b"HTTP/1.1 403 Forbidden\r\nServer: Transmission\r\n\r\n"),
    (21, "banner", "vsftpd", "3.0.5", b"220 (vsFTPd 3.0.5)\r\n"),
    (2121, "banner", "pure-ftpd", None, b"220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n"),
    (
        21,
        "banner",
        "proftpd-dfsg",
        None,
        b"220 ProFTPD Server (Debian) [::ffff:192.0.2.1]\r\n",
        b"211-Features:\r\n CLNT\r\n CSID\r\n EPRT\r\n211 End\r\n",
    ),
    (
        21,
        "banner",
        "proftpd-dfsg",
        None,
        b"220 ProFTPD Server (Debian) [::ffff:192.0.2.1]\r\n",
        b"211-Features:\r\n CLNT\r\n EPRT\r\n211 End\r\n",
    ),
    (21, "banner", "proftpd-dfsg", None, b"220 ProFTPD Server (Debian) [::ffff:192.0.2.1]\r\n"),
    (
        5672,
        "start",
        "rabbitmq-server",
        "3.9.13",
        b"cluster_nameS\0\0\0\x0bversion 9.9\x07productS\0\0\0\x08RabbitMQ\x07versionS\0\0\0\x063.9.13",
    ),
    (5672, "start", "rabbitmq-server", "3.9.13", b"\x07versionS\0\0\0\x063.9.13\x07productS\0\0\0\x08RabbitMQ"),
    (25, "ehlo", "postfix", "3.6.4", b"220 mail ESMTP Postfix 3.6.4 (Ubuntu)\r\n"),
    (25, "ehlo", "postfix", None, b"220 mail ESMTP Postfix\r\n"),
    (25, "ehlo", "postfix", None, b"220 mail ESMTP Postfix\r\n", b"502 5.5.2 Error: command not recognized\r\n"),
    (119, "banner", "inn2", "2.6.4", b"200 news InterNetNews NNRP server INN 2.6.4 ready (posting ok)\r\n"),
    (389, "rootdse", "openldap", "2.5.11", b"0\x25\x04\x0bobjectClass\x04\x0fOpenLDAProotDSE OpenLDAP 2.5.11"),
    (389, "rootdse", "openldap", None, b"0\x25\x04\x0bobjectClass1\x16\x04\x03top\x04\x0fOpenLDAProotDSE"),
    (2181, "srvr", "zookeeper", "3.4.13-6ubuntu4", b"Zookeeper version: 3.4.13-6ubuntu4--1, built on Wed, 23 Mar 2022"),
    (3493, "version", "nut", "2.7.4", b"Network UPS Tools upsd 2.7.4 - http://www.networkupstools.org/\n"),
    (3310, "version", "clamav", "0.103.12", b"ClamAV 0.103.12/27500/Sat Jan  2 08:00:00 2027\n"),
    (4222, "info", "nats-server", "2.10.7", b'INFO {"server_id":"N","version":"2.10.7","proto":1}\r\n'),
    (4730, "version", "gearmand", "1.1.19.1", b"OK 1.1.19.1+ds\n"),
    (4949, "version", "munin", "2.0.57", b"# munin node at a\n", b"munins node on a version: 2.0.57\n"),
    (5070, "options", "kamailio", "5.5.4", b"SIP/2.0 200 OK\r\nServer: kamailio (5.5.4 (x86_64/linux))\r\n\r\n"),
    (6600, "banner", "mpd", None, b"OK MPD 0.23.5\n"),
    (
        6667,
        "version",
        "ngircd",
        "26.1",
        b":a 002 b :Your host is a, running version ngircd-26.1 (x86_64/pc/linux-gnu)\r\n",
    ),
    (3310, "version", "clamav", None, b"COMMAND UNAVAILABLE\0"),
    (10050, "version", "zabbix", "5.0.17", b"ZBXD\x01\x06\0\0\0\0\0\0\x005.0.17"),
    (11211, "version", "memcached", "1.6.14", b"VERSION 1.6.14\r\n"),
    (11300, "stats", "beanstalkd", "1.12", b'OK 900\r\n---\npid: 80\nversion: "1.12"\n'),
    (123, "readvar", "ntpsec", "1.2.1", b'system="Linux/6.1.0", version="ntpd ntpsec-1.2.1",\r\n'),
    (3478, "binding", "coturn", "4.5.2", b"\0\x08\0\x01\r\x97\xac\x1e\0\x0c\x80\x22\0\x18Coturn-4.5.2 'dan Eider'"),
    (3050, "version", "firebird3.0", "3.0", b"LI-V6.3.8.33535 Firebird 3.0"),
    (3050, "version", "firebird4.0", "4.0", b"LI-V6.3.5.3140 Firebird 4.0"),
    (9102, "version", "bacula", "9.6.7", b"2000 OK Bacula 9.6.7 (10 December 2020)"),
    (
        445,
        "ntlm",
        "samba",
        None,
        b"NTLMSSP\0\x02\0\0\0" + bytes(36) + b"\x06\x01\0\0\0\0\0\x0f\x02\0\x02\0A\0\x04\0\0\0\x03\0\x02\0a\0",
    ),
    (3389, "ntlm", "xrdp", None, b"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\0\0\0\0"),
    (
        8080,
        "http /",
        "tomcat11",
        None,
        b'HTTP/1.1 200 \r\nAccept-Ranges: bytes\r\nETag: W/"1905-1798870502456"\r\nContent-Type: text/html\r\n\r\n<title>Apache Tomcat</title><code>/etc/tomcat11/tomcat-users.xml</code>',
    ),
    (
        8080,
        "http /",
        "tomcat9",
        None,
        b'HTTP/1.1 200 \r\nAccept-Ranges: bytes\r\nETag: W/"1895-1798855491059"\r\nContent-Type: text/html\r\n\r\n<title>Apache Tomcat</title><code>/etc/tomcat9/tomcat-users.xml</code>',
    ),
    (
        5222,
        "stream",
        "prosody",
        None,
        b"<stream:error><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>This server does not serve a</text>",
    ),
    (3690, "greeting", "subversion", None, b"( success ( 2 2 ( ) ( edit-pipeline svndiff1 ) ) ) "),
    (9418, "error", "git", None, b"0033ERR access denied or repository not exported: /"),
    (
        5432,
        "startup",
        "postgresql",
        None,
        b"E\0\0\0\x9dSFATAL\0VFATAL\0C0A000\0Mx\0Fpostmaster.c\0L2144\0RProcessStartupPacket\0\0",
    ),
    (
        9095,
        "http /",
        "cockpit",
        None,
        WEB + b'\r\n<script type="text/javascript" src="cockpit/static/login.js"></script>',
    ),
    (
        143,
        "capability",
        "cyrus-imapd",
        "3.6.1-4+deb12u3",
        b"* OK [CAPABILITY IMAP4rev1 LITERAL+ ID ENABLE] a Cyrus IMAP 3.6.1-Debian-3.6.1-4+deb12u3 server ready\r\n",
    ),
    (
        110,
        "capa",
        "cyrus-imapd",
        "3.4.3-3build2",
        b"+OK a Cyrus POP3 3.4.3-Debian-3.4.3-3build2 server ready <1@a>\r\n",
    ),
    (
        2181,
        "envi",
        "openjdk-lts",
        "11.0.30",
        b"Environment:\nzookeeper.version=3.4.13-6ubuntu4.1--1, built on Fri, 01 Dec 2023 17:14:44 +0100\nhost.name=a\n"
        b"java.version=11.0.30\njava.vendor=Ubuntu\njava.home=/usr/lib/jvm/java-11-openjdk-amd64\n",
    ),
    (
        3389,
        "ntlm",
        "xrdp",
        None,
        b"\x03\0\0\x13\x0e\xd0\0\0\x124\0\x02\x01\x08\0\x01\0\0\0",
        b"certificate",
        b"\x03\0\0\x09\x02\xf0\x80!\x80",
    ),
    (
        23,
        "banner",
        "inetutils",
        None,
        b"\xff\xfb%\xff\xfb&\xff\xfd\x18\xff\xfd \xff\xfd#\xff\xfd'\xff\xfd$",
        b"\xff\xfb\x03",
    ),
    (
        161,
        "engine",
        "net-snmp",
        None,
        bytes.fromhex("3068020103300e020101020300ffe3040100020103042130")
        + bytes.fromhex("1f041180001f8880a1b2c3d4e5f6a7b80000000002010102012a0400040004003030"),
    ),
    (6432, "startup", "pgbouncer", None, b"E\0\0\0:SFATAL\0C08P01\0Mbad packet header: '0000000800040000'\0\0"),
]
# Tomcat itself answers
ALSO = {
    8080: [
        {
            "ip": "a",
            "port": 8080,
            "kind": "tcp",
            "question": "short",
            "answers": [base64.b64encode(b'<!doctype html><html lang="en"><head><title>HTTP Status 404').decode()],
        }
    ]
}


def cases():
    """(one answer as it is saved, program, version)"""
    for port, question, source, version, *answers in EXAMPLES:
        yield {
            "ip": "a",
            "port": port,
            "kind": "udp" if port in {one[0] for one in UDP} else "tcp",
            "question": question,
            "answers": [base64.b64encode(one).decode() for one in answers],
        }, source, version


def without(raw):
    """The rules that find nothing in any of these answers"""
    texts = {
        (see.SAFE.get(answer["port"], answer["port"]), b"\n" + b"\n".join(map(base64.b64decode, answer["answers"])))
        for answer in raw
        if answer.get("answers")
    }
    for name, rules in (("RULES", see.RULES), ("HINTS", see.HINTS)):
        for ports, pattern, source, *_ in rules:
            if not any((ports is None or port in ports) and re.search(pattern, text, re.S) for port, text in texts):
                yield "%s: %s %r" % (name, source, pattern)
