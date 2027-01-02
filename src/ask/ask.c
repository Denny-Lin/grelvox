/* What is asked at each port. The questions of one service stand in its own file, and the tables
 * here name them. No question has a password or the name of a user, and none changes anything.
 *
 * Some questions come in pairs: one that every version answers in the same way, then almost the
 * same one with something odd in it, which a fix refuses. */
#include "ask.h"

#include <string.h>

/* The most common ones first: where a firewall drops everything, only the first ones are tried. */
const int usual_ports[] = {
	22,   80,   443,  25,	 53,   445,   3306, 5432, 110,	143,  8080,  993,
	995,  21,   3389, 6379,	 465,  111,   631,  389,  9100, 8443, 5672,  15672,
	3128, 1883, 873,  11211, 9090, 9091,  23,   88,	  853,	636,  2181,  2379,
	5222, 8000, 8086, 5000,	 4222, 10050, 119,  749,  783,	2121, 2222,  3050,
	3260, 3310, 3493, 3551,	 3632, 3690,  4730, 4949, 5060, 5666, 5900,  5901,
	6081, 6432, 6600, 6667,	 8118, 8200,  8404, 8888, 9102, 9418, 11300, 64738,
};
const size_t n_usual_ports = sizeof(usual_ports) / sizeof(*usual_ports);
const int usual_udp_ports[] = { 53, 123, 161, 111, 5060, 69, 1900, 3478, 5353, 1812, 64738 };
const size_t n_usual_udp_ports = sizeof(usual_udp_ports) / sizeof(*usual_udp_ports);

/* The questions of one port, as a table: what does not need more than a few words */
struct simple {
	int port;
	const char *name;
	bool waits; /* the server speaks first */
	struct bytes says[3];
};

#define B(literal)                                     \
	{                                              \
		(char *)(literal), sizeof(literal) - 1 \
	}
#define STREAM \
	"<?xml version='1.0'?><stream:stream to='lab.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
#define SIP(kind, more)                                                             \
	"OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/" kind " lab;branch=z9hG4bK1" more \
	"Max-Forwards: 0\r\nContent-Length: 0\r\n\r\n"
#define SIP_TCP    \
	SIP("TCP", \
	    "\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\n")
#define SIP_UDP    \
	SIP("UDP", \
	    ";rport\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nContact: <sip:lab@lab>\r\n")
#define POSTGRES                                                                                \
	"\0\0\0\x08\0\4\0\0" /* asks for protocol 4.0; the refusal names the line of the source \
				code */

static const struct simple simple[] = {
	{ 22, "banner", true, { { 0 } } },
	{ 22, "key exchange", true, { B("SSH-2.0-lab\r\n") } },
	{ 2222, "banner", true, { { 0 } } },
	{ 23,
	  "banner",
	  true,
	  { B("\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x1f\xff\xfc\x21\xff\xfc\x22\xff\xfc\x01\xff\xfd\x03") } },
	{ 119, "banner", true, { B("CAPABILITIES\r\n"), B("QUIT\r\n") } },
	/* The administration of Kerberos: a call that does nothing (number 0), in the old way to
	   sign in and with nothing in it. One without the fix writes a line to its log. */
	{ 749,
	  "flavour",
	  false,
	  { B("\x80\0\0\x28\x11\x11\x11\x11\0\0\0\0\0\0\0\2\0\0\x08\x40\0\0\0\2\0\0\0\0\0\4\x93\xe1\0\0\0\0\0\0\0\0\0\0\0\0") } },
	{ 783, "ping", false, { B("PING SPAMC/1.2\r\n\r\n") } },
	{ 783,
	  "headers",
	  false,
	  { B("HEADERS SPAMC/1.2\r\nContent-length: 59\r\n\r\nFrom: lab@lab.test\r\nTo: lab@lab.test\r\nSubject: lab\r\n\r\nlab\r\n") } },
	{ 2181, "srvr", false, { B("srvr") } },
	{ 2181, "envi", false, { B("envi") } },
	{ 3306, "greeting", true, { { 0 } } },
	{ 3310, "version", false, { B("zVERSION\0") } },
	{ 3493, "ver", false, { B("VER\n"), B("LOGOUT\n") } },
	{ 3690, "greeting", true, { { 0 } } },
	{ 4222, "info", true, { { 0 } } },
	{ 4730, "version", false, { B("version\n") } },
	{ 4949, "version", true, { B("version\n"), B("quit\n") } },
	{ 5222, "stream", false, { B(STREAM) } },
	{ 5432, "startup", false, { B(POSTGRES) } },
	{ 6432, "startup", false, { B(POSTGRES) } },
	{ 3551, "status", false, { B("\0\6status") } },
	{ 9418, "error", false, { B("002agit-upload-pack /\0host=lab\0\0version=2\0") } },
	{ 5672, "header", false, { B("AMQP\0\0\x09\1") } },
	{ 5900, "security", true, { B("RFB 003.008\n") } },
	{ 5901, "security", true, { B("RFB 003.008\n") } },
	{ 5060, "options", false, { B(SIP_TCP) } },
	{ 5070, "options", false, { B(SIP_TCP) } },
	{ 6379, "info", false, { B("INFO server\r\n"), B("QUIT\r\n") } },
	{ 6600, "banner", true, { { 0 } } },
	{ 6667,
	  "version",
	  true,
	  { B("NICK lab\r\nUSER lab 0 * :lab\r\n"), B("VERSION\r\n"), B("QUIT\r\n") } },
	{ 10050, "version", false, { B("ZBXD\1\x0d\0\0\0\0\0\0\0agent.version") } },
	{ 11211, "version", false, { B("version\r\n"), B("stats\r\n"), B("quit\r\n") } },
	{ 11300, "stats", false, { B("stats\r\n"), B("quit\r\n") } },
	{ 1433,
	  "prelogin",
	  false,
	  { B("\x12\1\0\x29\0\0\0\0\0\0\x15\0\6\1\0\x1b\0\1\2\0\x1c\0\1\3\0\x1d\0\4\xff\0\0\0\0\0\0\2\0\0\0\0\0") } },
	{ 135, "banner", true, { { 0 } } },
};

/* What is sent once with UDP */
static const struct {
	int port;
	const char *name;
	struct bytes says;
} simple_udp[] = {
	{ 69, "read", B("\0\1lab-not-there\0octet\0") },
	{ 111, "dump",
	  B("\x12\x34\x56\x78\0\0\0\0\0\0\0\2\0\1\x86\xa0\0\0\0\2\0\0\0\4\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0") },
	{ 123, "readvar", B("\x16\2\0\1\0\0\0\0\0\0\0\0") },
	{ 64738, "ping", B("\0\0\0\0lab12345") },
	{ 1900, "search",
	  B("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n") },
	{ 3478, "binding", B("\0\1\0\0\x21\x12\xa4\x42lab123456789") },
	{ 5060, "options", B(SIP_UDP) },
	{ 5070, "options", B(SIP_UDP) },
	{ 1812, "status", B("\x0c\1\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0") },
	{ 5353, "services",
	  B("\0\0\0\0\0\1\0\0\0\0\0\0\x09_services\7_dns-sd\4_udp\5local\0\0\x0c\0\1") },
};

/* A server of Mumble speaks first, behind TLS. */
static void ask_mumble(struct maker *m)
{
	question(m, "version");
	step(m, TLS, NO_BYTES);
	wait_first(m);
}

/* The ports whose questions need code: see the other files here */
static const struct service {
	int port;
	void (*ask)(struct maker *m);
} services[] = {
	{80, ask_web_80}, {8080, ask_web}, {443, ask_web_tls}, {8443, ask_web_tls}, {6081, ask_varnish}, {3128, ask_squid},
	{21, ask_ftp_21}, {2121, ask_ftp}, {25, ask_mail}, {465, ask_mail_tls}, {110, ask_pop}, {995, ask_pop_tls}, {143, ask_imap}, {993, ask_imap_tls},
	{53, ask_dns}, {5301, ask_dns_5301}, {5302, ask_dns_version}, {5303, ask_dns_version}, {5304, ask_dns_version},
	{853, ask_dns_tls},
	{88, ask_kerberos}, {389, ask_ldap}, {636, ask_ldap_tls},
	{445, ask_smb}, {3389, ask_desktop}, {5985, ask_winrm},
	{873, ask_rsync}, {1883, ask_mosquitto}, {5666, ask_nrpe}, {64738, ask_mumble},
}, udp_services[] = {
	{53, ask_dns_udp}, {5301, ask_dns_udp}, {5302, ask_dns_udp}, {5303, ask_dns_udp}, {5304, ask_dns_udp},
	{161, ask_snmp},
};

static void ask_simple(struct maker *m, const struct simple *from)
{
	question(m, from->name);
	if (from->waits)
		wait_first(m);
	for (int i = 0; i < 3 && from->says[i].p; i++)
		step(m, SEND, from->says[i]);
}

static void ask_service(struct maker *m, const struct service *from, size_t n, int port)
{
	for (size_t i = 0; i < n; i++)
		if (from[i].port == port)
			from[i].ask(m);
}

struct questions questions_for(struct pool *pool, const char *ip, int port)
{
	struct maker m = { .pool = pool, .ip = ip };

	ask_pages(&m, port);
	for (size_t i = 0; i < sizeof(simple) / sizeof(*simple); i++)
		if (simple[i].port == port)
			ask_simple(&m, &simple[i]);
	ask_service(&m, services, sizeof(services) / sizeof(*services), port);
	if (!m.out.n) { /* any other port: many programs speak first */
		question(&m, "banner");
		wait_first(&m);
	}
	return m.out;
}

struct questions questions_for_udp(struct pool *pool, int port)
{
	struct maker m = { .pool = pool };

	for (size_t i = 0; i < sizeof(simple_udp) / sizeof(*simple_udp); i++)
		if (simple_udp[i].port == port) {
			question(&m, simple_udp[i].name);
			step(&m, SEND, simple_udp[i].says);
		}
	ask_service(&m, udp_services, sizeof(udp_services) / sizeof(*udp_services), port);
	return m.out;
}

/* Not for everybody: guards write down the key exchange that stops and the unknown name; SNMP needs
 * the word "public", which works like a password that everybody knows; a printer may print what
 * comes to port 9100; the filter for spam may learn from the mail; a forbidden page looks like a
 * failed login to fail2ban; rsync names a line of its source code only when it refuses to let us
 * write. */
bool is_careful(int port, const char *name)
{
	static const struct {
		int port;
		const char *name;
	} careful[] = {
		{ 22, "key exchange" },
		{ 88, "error" },
		{ 161, "sysdescr" },
		{ 9100, "http /metrics" },
		{ 783, "headers" },
		{ 873, "refusal" },
		{ 873, "rule" },
		{ 80, "http /lab.phps" },
		{ 8080, "http /lab.phps" },
		{ 3128, "transfer" },
		{ 3128, "gopher" },
		{ 3128, "http /squid-internal-static/icons/SN.png" },
		{ 445, "comment" },
	};

	for (size_t i = 0; i < sizeof(careful) / sizeof(*careful); i++)
		if (careful[i].port == port && !strcmp(careful[i].name, name))
			return true;
	return false;
}

/* Whether an answer at this port shows the pattern, if "question" is not NULL only one to it */
static bool seen(int port, const char *question, const char *pattern, const struct answer *answers,
		 size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (answers[i].port != port ||
		    (question && strcmp(answers[i].question, question) != 0))
			continue;
		for (size_t k = 0; k < answers[i].n; k++)
			if (has(pattern, answers[i].parts[k]))
				return true;
	}
	return false;
}

/* Some questions are asked only when an earlier answer at the same port shows that the program is
 * there. A web server before Tomcat would write its three down as bad. Strict guards count each
 * visit to a mail server that ends without a login, and five are too many. So there nothing is
 * asked twice. */
bool is_needed(int port, const char *name, const struct answer *answers, size_t n)
{
#define HEAD "\\AHTTP/1\\.1 (?:(?!\\r?\\n\\r?\\n).)*?\\nServer: "
#define TOMCAT \
	"(?is)\\A(?!.*\\n(?:Server|Via|Age|X-Varnish|X-Cache):).*(?:Apache Tomcat/|<title>Apache Tomcat</title>)"
#define VARNISH "\\(Varnish/|\\nX-Varnish:"
/* Only the packages of Debian and Ubuntu have this picture, and it has the date of the package. */
#define PICTURE "http /icons/openlogo-75.png"
#define SINCE_2018 \
	"\\AHTTP/1\\.1 200 (?:(?!\\r?\\n\\r?\\n).)*?\\nServer: Apache(?:/2(?:\\.4)?)?\\r(?:(?!\\r?\\n\\r?\\n).)*?\\nLast-Modified: \\w{3}, \\d\\d \\w{3} 20(?:1[89]|[2-9]\\d) "
	static const struct {
		const char *name, *pattern;
	} only[] = {
		{ "padding", "unbound \\d" },
		{ "crowd", "unbound 1\\.13\\.1" },
		{ "heads", HEAD "nginx" },
		{ "allowed", HEAD "Apache/2\\.4\\.(?:2[89]|[3-9]\\d|\\d{3})\\b" },
		{ "literal", "Exim" },
		{ "chunk", "Postfix" },
		{ "chunked", TOMCAT },
		{ "short", TOMCAT },
		{ "range", TOMCAT },
		{ "two hosts", VARNISH },
		{ "no host", VARNISH },
		{ "http /js/tmpl/connection.ejs", "RabbitMQ" },
		{ "http /js/tmpl/overview.ejs", "RabbitMQ" },
	};
	int other = same_server(port);

	if (!strcmp(name, "allowed") &&
	    seen(port, NULL, "\\nServer: Apache/(?:1|2\\.[0-3]|2\\.4\\.(?:\\d|1\\d|2[0-7])\\b)",
		 answers, n))
		return false; /* an older one stands before it or behind it */
	if (!strcmp(name, "allowed") && seen(port, PICTURE, SINCE_2018, answers, n))
		return true; /* it hides its version */
	for (size_t i = 0; i < sizeof(only) / sizeof(*only); i++)
		if (!strcmp(only[i].name, name))
			return seen(port, NULL, only[i].pattern, answers, n);
	/* only Postfix names its release, and nobody uses an answer without that */
	if (starts_with(name, "library") && plain_port(port) == 25)
		return seen(port, NULL,
			    name[7] == 0   ? "Postfix \\((?:Ubuntu|Debian)" :
			    name[8] == 'z' ? "Postfix \\(Debian/GNU\\)" :
					     "Postfix \\(Debian\\)",
			    answers, n);
	return !(other && seen(other, NULL, "Dovecot|^220 |^\\+OK|^\\* OK", answers, n));
}
