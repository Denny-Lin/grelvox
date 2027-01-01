"""Asks every open port of the lab one short question per protocol and keeps the raw answers.

  python3 lab/ask.py HOSTS PORTS UDP-PORTS [--slow] > raw.json

One connection per question, no login, no password. HOSTS has lines "address name". The questions in SLOW are
asked only with --slow.
"""
import base64
import concurrent.futures
import contextlib
import json
import os
import socket
import ssl
import struct
import sys
import time
import zlib

HTTP = {80, 631, 2379, 3128, 5000, 6081, 8000, 8080, 8086, 8118, 8200, 8222, 8404, 8888, 9090, 9092, 9095, 9100, 15672}
NTLM = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(16) + bytes([10, 0, 0x61, 0x4A, 0, 0, 0, 15])  # asks for the challenge only

# Not for everybody: guards write down the first two; SNMP needs the word "public", which works like a password that
# everybody knows; a printer may print what comes to port 9100; the filter for spam may learn from the mail.
SLOW = {(22, "key exchange"), (88, "error"), (161, "sysdescr"), (9100, "http /metrics"), (783, "headers")}


def smb(command, number, body):
    head = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, command, 1, 0, 0, number, 0, 0, 0) + bytes(16)
    return struct.pack(">I", len(head + body)) + head + body


SMB = [smb(0, 0, struct.pack("<HHHHI", 36, 2, 1, 0, 0) + b"\x11" * 16 + bytes(8) + struct.pack("<HH", 0x0202, 0x0210)),
       smb(1, 1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(NTLM), 0) + NTLM)]


def der(tag, *items):
    body = b"".join(items)
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])
    return bytes([tag]) + size + body


RDP = bytes.fromhex("030000130ee000000000000100080003000000")  # says that it knows TLS and CredSSP
CREDSSP = der(0x30, der(0xA0, der(2, b"\x06")), der(0xA1, der(0x30, der(0x30, der(0xA0, der(4, NTLM))))))
TDS_OPTIONS = b"\x00" + struct.pack(">HH", 21, 6) + b"\x01" + struct.pack(">HH", 27, 1) + b"\x02" + struct.pack(">HH", 28, 1) + b"\x03" + struct.pack(">HH", 29, 4) + b"\xff"
TDS_BODY = TDS_OPTIONS + bytes(6) + b"\x02" + b"\x00" + bytes(4)
TDS = struct.pack(">BBHHBB", 18, 1, len(TDS_BODY) + 8, 0, 0, 0) + TDS_BODY
LDAP = der(0x30, der(2, b"\x01"), der(0x63, der(4), der(10, b"\0"), der(10, b"\0"), der(2, b"\0"), der(2, b"\0"), der(1, b"\0"),
                                      der(0x87, b"objectClass"), der(0x30, der(4, b"*"), der(4, b"+"))))
MONITOR = der(0x30, der(2, b"\x01"), der(0x63, der(4, b"cn=Monitor"), der(10, b"\0"), der(10, b"\0"), der(2, b"\0"), der(2, b"\0"), der(1, b"\0"),
                                         der(0x87, b"objectClass"), der(0x30, der(4, b"monitoredInfo"))))
MAIL = b"From: lab@lab.test\r\nTo: lab@lab.test\r\nSubject: lab\r\n\r\nlab\r\n"
SNMP = der(0x30, der(2, b"\x01"), der(4, b"public"), der(0xA0, der(2, b"\x01"), der(2, b"\0"), der(2, b"\0"), der(0x30, *(der(0x30, der(6, bytes.fromhex(oid)), der(5)) for oid in (
    "2b06010201010100", "2b06010201010200", "2b060104018f65640200", "2b06010201190603010201")))))  # description, kind, version of net-snmp, first installed package
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE
ANONYMOUS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NRPE encrypts without a certificate
ANONYMOUS.check_hostname, ANONYMOUS.verify_mode, ANONYMOUS.maximum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
ANONYMOUS.set_ciphers("ADH:AECDH:ALL:@SECLEVEL=0")
MQTT = bytes([0x10, 20]) + b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x08" + os.urandom(4).hex().encode()  # a used name would throw out its owner
SYS = bytes([0x82, 24, 0, 1]) + b"\x00\x13$SYS/broker/version\x00"
POSTGRES = struct.pack(">II", 8, 4 << 16)  # asks for protocol 4.0; the refusal names the line of the source code


def dns(name, tcp):
    q = b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(x)]) + x for x in name.split(b".")) + b"\x00\x00\x10\x00\x03"
    return struct.pack(">H", len(q)) + q if tcp else q


def nrpe():
    """Asks for the version, which NRPE tells every address that may ask."""
    body = lambda crc: struct.pack(">HHIH", 2, 1, crc, 0) + b"_NRPE_CHECK".ljust(1024, b"\0") + b"\0\0"
    return body(zlib.crc32(body(0)))


def kerberos(realm):
    """A ticket for a name that does not exist, in a realm that does not exist. No password goes with it."""
    name = lambda kind, *parts: der(0x30, der(0xA0, der(2, bytes([kind]))), der(0xA1, der(0x30, *(der(0x1B, p) for p in parts))))
    body = der(0x30, der(0xA0, der(3, bytes(5))), der(0xA1, name(1, b"lab-not-there")), der(0xA2, der(0x1B, realm)), der(0xA3, name(2, b"krbtgt", realm)),
               der(0xA5, der(0x18, b"20370101000000Z")), der(0xA7, der(2, b"\x01")), der(0xA8, der(0x30, der(2, b"\x12"))))
    request = der(0x6A, der(0x30, der(0xA1, der(2, b"\x05")), der(0xA2, der(2, b"\x0a")), der(0xA4, body)))
    return struct.pack(">I", len(request)) + request


def winrm(ip):
    return b"POST /wsman HTTP/1.1\r\nHost: %s\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n" % (ip.encode(), base64.b64encode(NTLM))


def http(path):
    return lambda ip: b"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: lab\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, ip.encode())


# port: [(name of the question, what to send in turn; None waits for the other side first)]
TCP = {
    21: [("banner", [None, b"SYST\r\n", b"FEAT\r\n", b"HELP\r\n", b"QUIT\r\n"])], 2121: [("banner", [None, b"SYST\r\n", b"FEAT\r\n", b"HELP\r\n", b"QUIT\r\n"])],
    22: [("banner", [None]), ("key exchange", [None, b"SSH-2.0-lab\r\n"])], 2222: [("banner", [None])],
    23: [("banner", [None, b"\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x1f\xff\xfc\x21\xff\xfc\x22\xff\xfc\x01\xff\xfd\x03"])],
    25: [("ehlo", [None, b"EHLO lab.test\r\n", b"HELP\r\n", b"QUIT\r\n"])],
    53: [("version", [dns(b"version.bind", True)]), ("authors", [dns(b"authors.bind", True)])], 5301: [("version", [dns(b"version.bind", True)])], 5302: [("version", [dns(b"version.bind", True)])],
    110: [("capa", [None, b"CAPA\r\n", b"QUIT\r\n"])], 143: [("capability", [None, b"a CAPABILITY\r\n", b"b ID NIL\r\n", b"c LOGOUT\r\n"])],
    119: [("banner", [None, b"CAPABILITIES\r\n", b"QUIT\r\n"])],
    88: [("error", [kerberos(b"LAB-NOT-THERE")])], 389: [("rootdse", [LDAP]), ("monitor", [MONITOR])], 445: [("ntlm", SMB)],
    783: [("ping", [b"PING SPAMC/1.2\r\n\r\n"]), ("headers", [b"HEADERS SPAMC/1.2\r\nContent-length: %d\r\n\r\n%s" % (len(MAIL), MAIL)])], 873: [("greeting", [None])],
    1883: [("version", [MQTT, SYS])], 2181: [("srvr", [b"srvr"]), ("envi", [b"envi"])],
    3306: [("greeting", [None])], 3310: [("version", [b"zVERSION\0"])], 3389: [("ntlm", [RDP, "tls", CREDSSP])],
    3493: [("ver", [b"VER\n", b"LOGOUT\n"])], 3690: [("greeting", [None])],
    4222: [("info", [None])], 4730: [("version", [b"version\n"])], 4949: [("version", [None, b"version\n", b"quit\n"])],
    5222: [("stream", [b"<?xml version='1.0'?><stream:stream to='lab.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"])],
    5432: [("startup", [POSTGRES])], 5666: [("version", ["anonymous tls", nrpe()])], 3551: [("status", [b"\x00\x06status"])], 9418: [("error", [b"002agit-upload-pack /\0host=lab\0\0version=2\0"])],
    64738: [("version", ["tls", None])], 5672: [("header", [b"AMQP\x00\x00\x09\x01"])], 5901: [("security", [None, b"RFB 003.008\n"])],
    5070: [("options", [b"OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/TCP lab;branch=z9hG4bK1\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 5\r\nContent-Length: 0\r\n\r\n"])],
    6379: [("info", [b"INFO server\r\n", b"QUIT\r\n"])], 6432: [("startup", [POSTGRES])], 6600: [("banner", [None])],
    6667: [("version", [None, b"NICK lab\r\nUSER lab 0 * :lab\r\n", b"VERSION\r\n", b"QUIT\r\n"])],
    10050: [("version", [b"ZBXD\x01\x0d\x00\x00\x00\x00\x00\x00\x00agent.version"])],
    11211: [("version", [b"version\r\n", b"quit\r\n"])], 11300: [("stats", [b"stats\r\n", b"quit\r\n"])],
    1433: [("prelogin", [TDS])], 5985: [("ntlm", [winrm])], 135: [("banner", [None])],
}
PATHS = {631: [b"/", b"/cups.css"], 2379: [b"/version"], 5000: [b"/v2/"], 8086: [b"/ping"], 9090: [b"/version"], 9091: [b"/api/v1/status/buildinfo"], 9092: [b"/transmission/rpc", b"/transmission/web/index.html"],
         9095: [b"/", b"/cockpit/static/login.css", b"/cockpit/login"], 9100: [b"/metrics"], 8000: [b"/status-json.xsl", b"/style.css"], 8080: [b"/", b"/lab-not-there"], 80: [b"/", b"/lab-not-there", b"/icons/README.html", b"/icons/ubuntu-logo.png", b"/icons/openlogo-75.png"], 8404: [b"/"], 8118: [b"http://config.privoxy.org/"], 3128: [b"/", b"/squid-internal-static/icons/SN.png"]}
SIP = b"OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/UDP lab;branch=z9hG4bK1;rport\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nContact: <sip:lab@lab>\r\nMax-Forwards: 5\r\nContent-Length: 0\r\n\r\n"
UDP = {
    53: ("version", dns(b"version.bind", False)), 5301: ("version", dns(b"version.bind", False)), 5302: ("version", dns(b"version.bind", False)),
    69: ("read", b"\x00\x01lab-not-there\x00octet\x00"), 111: ("dump", bytes.fromhex("1234567800000000000000020001 86a00000000200000004".replace(" ", "")) + bytes(16)),
    123: ("readvar", bytes([0x16, 2, 0, 1]) + bytes(8)), 161: ("sysdescr", SNMP),
    64738: ("ping", bytes(4) + b"lab12345"), 1900: ("search", b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    3478: ("binding", b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"lab123456789"), 5060: ("options", SIP), 5070: ("options", SIP),
    1812: ("status", b"\x0c\x01\x00\x14" + bytes(16)), 5353: ("services", bytes.fromhex("000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001")),
}


def read(sock, wait):
    out, end = b"", time.time() + wait
    while time.time() < end and len(out) < 60000:
        sock.settimeout(max(0.05, end - time.time()))
        try:
            data = sock.recv(8192)
        except OSError:
            break
        if not data:
            break
        out += data
        end = min(end, time.time() + 0.7)
    return out


def tcp(ip, port, name, steps):
    got, sock = [], socket.create_connection((ip, port), 4)
    with contextlib.closing(sock):
        for step in steps:
            if step in ("tls", "anonymous tls"):
                sock.settimeout(5)
                try:
                    sock = (TLS if step == "tls" else ANONYMOUS).wrap_socket(sock)
                except (OSError, ValueError) as error:
                    got.append(base64.b64encode(b"no TLS: " + str(error).encode()).decode())
                    break
                got.append(base64.b64encode(sock.getpeercert(True) or b"").decode())
                continue
            if step is not None:
                sock.sendall(step(ip) if callable(step) else step)
            got.append(base64.b64encode(read(sock, 6)).decode())
    return {"ip": ip, "port": port, "kind": "tcp", "question": name, "answers": got}


def udp(ip, port):
    name, data = UDP[port]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((ip, port))
        sock.send(data)
        answer = read(sock, 3)
    return {"ip": ip, "port": port, "kind": "udp", "question": name, "answers": [base64.b64encode(answer).decode()]}


def one_host(line):
    ip, out = line.split()[0], []
    for port in TCP_PORTS:
        questions = [("http " + p.decode(), [http(p)]) for p in PATHS.get(port, [b"/"])] if port in HTTP | set(PATHS) else TCP.get(port, [("banner", [None])])
        for name, steps in questions:
            if (port, name) in SKIP:
                continue
            try:
                out.append(tcp(ip, port, name, steps))
            except OSError as error:
                if isinstance(error, ConnectionRefusedError):
                    break
                out.append({"ip": ip, "port": port, "kind": "tcp", "question": name, "error": str(error)})
    for port in (p for p in UDP_PORTS if p in UDP and (p, UDP[p][0]) not in SKIP):
        try:
            out.append(udp(ip, port))
        except OSError as error:
            out.append({"ip": ip, "port": port, "kind": "udp", "question": "", "error": repr(error)})
    return out


if __name__ == "__main__":
    TCP_PORTS, UDP_PORTS = ([int(x) for x in open(f).read().split(",")] for f in sys.argv[2:4])
    SKIP = set() if "--slow" in sys.argv else SLOW
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        json.dump([a for part in pool.map(one_host, open(sys.argv[1]).read().splitlines()) for a in part], sys.stdout, indent=0)
