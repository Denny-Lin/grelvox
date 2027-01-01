/* What is asked at each port. No question has a password or the name of a user, and none changes anything.
 *
 * Some questions come in pairs: one that every version answers in the same way, then almost the same one with something
 * odd in it, which a fix refuses. */
#include "grelvox.h"

#include <openssl/rand.h>
#include <string.h>

/* The most common ones first: where a firewall drops everything, only the first ones are tried. */
const int usual_ports[] = {
	22, 80, 443, 25, 53, 445, 3306, 5432, 110, 143, 8080, 993, 995, 21, 3389, 6379, 465, 111, 631, 389, 9100, 8443, 5672, 15672, 3128, 1883, 873,
	11211, 9090, 9091, 23, 88, 853, 636, 2181, 2379, 5222, 8000, 8086, 5000, 4222, 10050, 119, 749, 783, 2121, 2222, 3050, 3260, 3310, 3493, 3551,
	3632, 3690, 4730, 4949, 5060, 5666, 5900, 5901, 6081, 6432, 6600, 6667, 8118, 8200, 8404, 8888, 9102, 9418, 11300, 64738,
};
const size_t n_usual_ports = sizeof(usual_ports) / sizeof(*usual_ports);
const int usual_udp_ports[] = {53, 123, 161, 111, 5060, 69, 1900, 3478, 5353, 1812, 64738};
const size_t n_usual_udp_ports = sizeof(usual_udp_ports) / sizeof(*usual_udp_ports);

/* ---- putting questions together ---- */

struct maker {
	struct pool *pool;
	struct questions out;
};

static void question(struct maker *m, const char *name)
{
	size_t n = m->out.n;

	m->out.in = more(m->pool, m->out.in, n * sizeof(*m->out.in), (n + 1) * sizeof(*m->out.in));
	m->out.in[n].name = name;
	m->out.n++;
}

static void step(struct maker *m, enum step_kind kind, struct bytes data)
{
	struct question *last = &m->out.in[m->out.n - 1];

	last->steps = more(m->pool, last->steps, last->n * sizeof(*last->steps), (last->n + 1) * sizeof(*last->steps));
	last->steps[last->n++] = (struct step){.kind = kind, .data = data};
}

#define NO_BYTES ((struct bytes){0})
#define say(m, literal) step(m, SEND, BYTES(literal))

static void wait_first(struct maker *m)
{
	step(m, WAIT, NO_BYTES);
}

static void build(struct maker *m, struct bytes (*make)(struct pool *, const char *, const struct bytes *, size_t))
{
	step(m, BUILD, NO_BYTES);
	m->out.in[m->out.n - 1].steps[m->out.in[m->out.n - 1].n - 1].build = make;
}

static void zeros(struct text *t, size_t n)
{
	while (n--)
		put(t, "", 1);
}

/* One value as in X.509, LDAP and Kerberos: kind, length, content */
static struct bytes der(struct pool *pool, int tag, struct bytes body)
{
	struct text t = {.pool = pool};

	put_number(&t, (uint64_t)tag, 1, true);
	if (body.n >= 256)
		put_number(&t, 0x820000 | body.n, 3, true);
	else if (body.n >= 128)
		put_number(&t, 0x8100 | body.n, 2, true);
	else
		put_number(&t, body.n, 1, true);
	put(&t, body.p, body.n);
	return done(&t);
}

static struct bytes join(struct pool *pool, size_t n, const struct bytes *parts)
{
	struct text t = {.pool = pool};

	for (size_t i = 0; i < n; i++)
		put(&t, parts[i].p, parts[i].n);
	return done(&t);
}

#define JOIN(pool, ...) join(pool, sizeof((struct bytes[]){__VA_ARGS__}) / sizeof(struct bytes), (struct bytes[]){__VA_ARGS__})
#define DER(pool, tag, ...) der(pool, tag, JOIN(pool, __VA_ARGS__))

static struct bytes with_size(struct pool *pool, int size, struct bytes body)
{
	struct text t = {.pool = pool};

	put_number(&t, body.n, size, true);
	put(&t, body.p, body.n);
	return done(&t);
}

/* ---- web ---- */

static struct bytes get(struct pool *pool, const char *ip, const char *path)
{
	bool six = strchr(ip, ':') != NULL;

	return bytes(words(pool, "GET %s HTTP/1.1\r\nHost: %s%s%s\r\nUser-Agent: grelvox\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, six ? "[" : "", ip, six ? "]" : ""));
}

static void page(struct maker *m, const char *ip, const char *path, bool tls)
{
	question(m, words(m->pool, "http %s", path));
	if (tls)
		step(m, TLS, NO_BYTES);
	step(m, SEND, get(m->pool, ip, path));
}

#define HOST "\r\nHost: lab.invalid\r\nUser-Agent: grelvox\r\nConnection: close\r\n"

/* Apache itself answers OPTIONS for any name; PHP inside it says that the file is not there. With Max-Forwards PHP-FPM is
 * not asked. Before 2.4.28 the answer could hold a piece of memory (CVE-2017-9798), so it is asked only where a newer
 * version shows: see is_needed(). */
static void allowed(struct maker *m)
{
	question(m, "allowed");
	say(m, "OPTIONS /lab-not-there HTTP/1.1" HOST "Max-Forwards: 0\r\n\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "OPTIONS /lab-not-there.phar HTTP/1.1" HOST "Max-Forwards: 0\r\n\r\n");
}

/* A fixed nginx writes one line about a bad request for it, which is far from what a guard blocks.
 * Two requests of the same size: few long lines, then a thousand short ones. Each has its own name, for a program in
 * front can make one line of many with the same name. "TE" has a meaning. For Squid a name that cannot exist. */
static void heads(struct maker *m)
{
	static const char signs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	struct text few = {.pool = m->pool}, many = {.pool = m->pool};
	int n = 0;

	put_words(&few, "GET / HTTP/1.1" HOST);
	put_words(&many, "GET / HTTP/1.1" HOST);
	for (int i = 0; i < 4; i++) {
		put_words(&few, "a: ");
		for (int k = 0; k < 1745; k++)
			put(&few, "b", 1);
		put_words(&few, "\r\n");
	}
	for (const char *a = signs; *a; a++)
		for (const char *b = signs; *b && n < 1000; b++)
			if (*a != 't' || *b != 'e') {
				put(&many, a, 1);
				put(&many, b, 1);
				put_words(&many, ": 1\r\n");
				n++;
			}
	put_words(&few, "\r\n");
	put_words(&many, "\r\n");
	question(m, "heads");
	step(m, SEND, done(&few));
	step(m, AGAIN, NO_BYTES);
	step(m, SEND, done(&many));
}

/* Three pairs for Tomcat: a body in pieces with HTTP/1.0, HEAD without a version of HTTP, and a part of a page for HEAD. */
static void tomcat(struct maker *m)
{
	question(m, "chunked");
	say(m, "GET /lab-not-there HTTP/1.1" HOST "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "GET /lab-not-there HTTP/1.0" HOST "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
	question(m, "short");
	say(m, "GET /lab-not-there\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "HEAD /lab-not-there\r\n");
	question(m, "range");
	say(m, "HEAD / HTTP/1.1" HOST "\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "HEAD / HTTP/1.1" HOST "Range: bytes=0-0\r\n\r\n");
}

static void varnish(struct maker *m)
{
	question(m, "two hosts");
	say(m, "GET /lab-not-there HTTP/1.1\r\nHost: lab.invalid\r\nHost: lab.invalid\r\n\r\n");
	say(m, "GET /lab-not-there HTTP/1.1\r\nHost: lab.invalid\r\n\r\n");
	question(m, "no host");
	say(m, "GET http://lab.invalid/lab-not-there HTTP/1.1" HOST "\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "GET http:///lab-not-there HTTP/1.1" HOST "\r\n");
}

static void squid(struct maker *m)
{
	question(m, "transfer");
	say(m, "GET http://lab.invalid/ HTTP/1.1" HOST "Transfer-Encoding: lab\r\n\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "GET http://lab.invalid/ HTTP/1.1" HOST "Transfer-Encoding: identity\r\n\r\n");
	question(m, "gopher");
	say(m, "GET / HTTP/1.1" HOST "\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "GET gopher://lab.invalid/ HTTP/1.1" HOST "\r\n");
}

/* ---- the library behind TLS ---- */

static void extension(struct text *t, int kind, struct bytes body)
{
	put_number(t, (uint64_t)kind, 2, true);
	put_number(t, body.n, 2, true);
	put(t, body.p, body.n);
}

static struct bytes greeting(struct pool *pool, struct bytes ciphers, struct bytes extensions)
{
	struct text body = {.pool = pool}, t = {.pool = pool};
	struct bytes all;

	put(&body, "\3\3", 2);
	for (int i = 0; i < 8; i++)
		put(&body, "lab.", 4);
	put(&body, "\0", 1);
	put_number(&body, ciphers.n, 2, true);
	put(&body, ciphers.p, ciphers.n);
	put(&body, "\1\0", 2);
	put_number(&body, extensions.n, 2, true);
	put(&body, extensions.p, extensions.n);
	all = done(&body);
	put(&t, "\x16\3\1", 3);
	put_number(&t, all.n + 4, 2, true);
	put(&t, "\1", 1);
	put_number(&t, all.n, 3, true);
	put(&t, all.p, all.n);
	return done(&t);
}

/* After the first answer of the server comes a message that is too short. It is refused before anything is decrypted; a
 * fix of OpenSSL changed the way to refuse it. */
static void library(struct maker *m, bool mail)
{
	struct text old = {.pool = m->pool}, zero = {.pool = m->pool}, key = {.pool = m->pool};

	extension(&old, 10, BYTES("\0\2\0\x17"));
	extension(&old, 11, BYTES("\1\0"));
	extension(&old, 13, BYTES("\0\x0c\4\3\5\3\4\1\5\1\x08\4\x08\5"));
	extension(&old, 0xff01, BYTES("\0"));
	/* A key for TLS 1.3 that is all zeros, which every server has to refuse */
	put_number(&key, 36, 2, true);
	put_number(&key, 29, 2, true);
	put_number(&key, 32, 2, true);
	zeros(&key, 32);
	extension(&zero, 10, BYTES("\0\4\0\x1d\0\x17"));
	extension(&zero, 13, BYTES("\0\x0e\4\3\5\3\4\1\5\1\x08\4\x08\5\x08\7"));
	extension(&zero, 43, BYTES("\2\3\4"));
	extension(&zero, 51, done(&key));
	for (int i = 0; i < 3; i++) {
		question(m, i == 0 ? "library" : i == 1 ? "library zero" : "library plain");
		if (mail) {
			wait_first(m);
			say(m, "EHLO lab.test\r\n");
			say(m, "STARTTLS\r\n");
		}
		if (i == 0) {
			step(m, SEND, greeting(m->pool, BYTES("\xc0\x2f\xc0\x2b\xc0\x30\xc0\x2c"), done(&old)));
			say(m, "\x16\3\3\0\x46\x10\0\0\x42\x41" /* the base point of P-256 */
				"\x04\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96"
				"\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5"
				"\x14\3\3\0\1\1\x16\3\3\0\x10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
		} else if (i == 1) {
			step(m, SEND, greeting(m->pool, BYTES("\x13\1\x13\2\x13\3"), done(&zero)));
		} else { /* a greeting without any TLS */
			say(m, "EHLO lab.test\r\n");
		}
	}
}

/* ---- names (DNS) ---- */

static struct bytes dns(struct pool *pool, const char *name, struct bytes kind, bool tcp)
{
	struct text t = {.pool = pool};

	put(&t, "\x12\x34\0\0\0\1\0\0\0\0\0\0", 12);
	while (*name) {
		size_t n = strcspn(name, ".");

		put_number(&t, n, 1, true);
		put(&t, name, n);
		name += n + (name[n] == '.');
	}
	put(&t, "", 1);
	put(&t, kind.p, kind.n);
	return tcp ? with_size(pool, 2, done(&t)) : done(&t);
}

#define TEXT_CH BYTES("\0\x10\0\3")

/* They are about a name in the class CH, which BIND answers to everybody, so it never writes down that it refused a stranger. */
static struct bytes authors(struct pool *pool, int records, struct bytes rest)
{
	struct text t = {.pool = pool};

	put(&t, "\x12\x34\0\0\0\1\0\0\0\0", 10);
	put_number(&t, (uint64_t)records, 2, true);
	put(&t, "\7authors\4bind\0\0\x10\0\3", 18);
	put(&t, rest.p, rest.n);
	return with_size(pool, 2, done(&t));
}

static void odd_names(struct maker *m)
{
	struct text chain = {.pool = m->pool};
	static const int places[] = {12, 30, 46, 62}; /* each name points to the one before */
	struct bytes all;

	for (int i = 0; i < 4; i++) {
		put_number(&chain, (uint64_t)(0xc000 + places[i]), 2, true);
		put(&chain, "\0\x10\0\3\0\0\0\0\0\4\3aaa", 14);
	}
	all = done(&chain);
	question(m, "chain");
	step(m, SEND, authors(m->pool, 3, (struct bytes){all.p, all.n / 4 * 3}));
	step(m, SEND, authors(m->pool, 4, all));
	question(m, "labels");
	for (int labels = 1; labels >= 0; labels--) {
		struct text t = {.pool = m->pool};

		put(&t, "\0\0\x2e\0\3\0\0\0\0\0\x55\0\x10\x0d", 14);
		put_number(&t, (uint64_t)labels, 1, true);
		put(&t, "\0\0\0\0\x70\0\0\0\x60\0\0\0\0\1\1a\0", 17);
		zeros(&t, 64);
		step(m, SEND, authors(m->pool, 1, done(&t)));
	}
}

/* Asks for the address of localhost, with empty options and then the wish for an answer of even length (RFC 7830) */
static struct bytes padded(struct pool *pool, int number, int before, bool wish)
{
	struct text t = {.pool = pool};

	put_number(&t, (uint64_t)number, 2, true);
	put(&t, "\1\0\0\1\0\0\0\0\0\1\x09localhost\0\0\1\0\1\0\0\x29\x04\xd0\0\0\0\0", 34);
	put_number(&t, (uint64_t)(4 * (before + wish)), 2, true);
	for (int i = 0; i < before; i++)
		put(&t, "\xfd\xe9\0\0", 4);
	if (wish)
		put(&t, "\0\x0c\0\0", 4);
	return with_size(pool, 2, done(&t));
}

/* A fixed Unbound reads only the first 100 options (CVE-2026-41292). The wish stands at place 100, then at 101. Before that
 * comes the version, in the same connection, so that most often one server answers all, and a question without the wish:
 * some programs make every answer even. */
static void padding(struct maker *m)
{
	question(m, "padding");
	step(m, TLS, NO_BYTES);
	step(m, SEND, JOIN(m->pool, dns(m->pool, "version.bind", TEXT_CH, true), padded(m->pool, 0x1235, 0, false), padded(m->pool, 0x1236, 99, true), padded(m->pool, 0x1237, 100, true)));
}

/* Asks for localhost with many empty options, and with one at the end that only servers send. Unbound refuses that one where it reads it. */
static struct bytes crowded(struct pool *pool, int number, int before, bool broken)
{
	struct text t = {.pool = pool};

	put_number(&t, (uint64_t)number, 2, true);
	put(&t, "\1\0\0\1\0\0\0\0\0\1\x09localhost\0\0\1\0\1\0\0\x29\x04\xd0\0\0\0\0", 34);
	put_number(&t, (uint64_t)(4 * before + (broken ? 6 : 0)), 2, true);
	for (int i = 0; i < before; i++)
		put(&t, "\xfd\xe9\0\0", 4);
	if (broken)
		put(&t, "\0\x0b\0\2\0\0", 6);
	return with_size(pool, 2, done(&t));
}

static void crowd(struct maker *m)
{
	question(m, "crowd");
	step(m, SEND, crowded(m->pool, 0x1235, 101, false));
	step(m, AGAIN, NO_BYTES);
	step(m, SEND, crowded(m->pool, 0x1236, 99, true));
	step(m, AGAIN, NO_BYTES);
	step(m, SEND, crowded(m->pool, 0x1237, 100, true));
}

/* ---- Windows and Samba ---- */

/* Asks for the challenge only */
#define NTLM_BYTES "NTLMSSP\0\1\0\0\0\x97\x82\x08\xe2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x0a\0\x61\x4a\0\0\0\x0f"
/* A session without a name and a password */
#define NOBODY "NTLMSSP\0\3\0\0\0\1\0\1\0\x40\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\x05\x8a\x08\x20\0"

static struct bytes smb(struct pool *pool, int command, int number, struct bytes body, uint64_t session, uint64_t tree)
{
	struct text t = {.pool = pool};

	put(&t, "\xfeSMB\x40\0\1\0\0\0\0\0", 12);
	put_number(&t, (uint64_t)command, 2, false);
	put(&t, "\1\0\0\0\0\0\0\0\0\0", 10);
	put_number(&t, (uint64_t)number, 8, false);
	put_number(&t, 0, 4, false);
	put_number(&t, tree, 4, false);
	put_number(&t, session, 8, false);
	zeros(&t, 16);
	put(&t, body.p, body.n);
	return with_size(pool, 4, done(&t));
}

static struct bytes session_setup(struct pool *pool, struct bytes token)
{
	struct text t = {.pool = pool};

	put(&t, "\x19\0\0\1\0\0\0\0\0\0\0\0\x58\0", 14);
	put_number(&t, token.n, 2, false);
	zeros(&t, 8);
	put(&t, token.p, token.n);
	return done(&t);
}

static void smb_start(struct maker *m)
{
	static const char body[] = "\x24\0\2\0\1\0\0\0\0\0\0\0\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\0\0\0\0\0\0\0\0\2\2\x10\2";

	step(m, SEND, smb(m->pool, 0, 0, (struct bytes){(char *)body, sizeof(body) - 1}, 0, 0));
	step(m, SEND, smb(m->pool, 1, 1, session_setup(m->pool, BYTES(NTLM_BYTES)), 0, 0));
}

/* One question of SMB 3.1.1 that offers two ways to sign: GMAC and CMAC */
static void signing(struct maker *m)
{
	struct text t = {.pool = m->pool};

	put(&t, "\x24\0\1\0\1\0\0\0\0\0\0\0", 12);
	for (int i = 0; i < 16; i++)
		put(&t, "\x11", 1);
	put(&t, "\x68\0\0\0\2\0\0\0\x11\3\0\0\1\0\x26\0\0\0\0\0\1\0\x20\0\1\0", 26);
	zeros(&t, 34);
	put(&t, "\x08\0\6\0\0\0\0\0\2\0\2\0\1\0", 14);
	question(m, "signing");
	step(m, SEND, smb(m->pool, 0, 0, done(&t), 0, 0));
}

static uint64_t number_at(struct bytes from, size_t place, int size)
{
	uint64_t out = 0;

	for (int i = size - 1; i >= 0; i--)
		out = out << 8 | (unsigned char)from.p[place + (size_t)i];
	return out;
}

/* The numbers of the session and of the share. Later answers can carry another number in the place of the share. */
static void smb_numbers(const struct bytes *got, size_t n, uint64_t *session, uint64_t *tree)
{
	*session = *tree = 0;
	for (size_t i = 0; i < n; i++)
		if (got[i].n >= 68 && !memcmp(got[i].p + 4, "\xfeSMB", 4)) {
			uint64_t now_session = number_at(got[i], 44, 8);

			*session = now_session ? now_session : *session;
			if (number_at(got[i], 16, 2) == 3)
				*tree = number_at(got[i], 40, 4);
		}
}

static void put_wide(struct text *t, const char *from)
{
	for (; *from; from++) {
		put(t, from, 1);
		put(t, "", 1);
	}
}

/* Samba tells everybody the text that describes it. By default that is "Samba" and its version. The steps are those of a
 * computer that lists the shares: a session without a name and a password, then one question. */
static struct bytes as_nobody(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	uint64_t session, tree;

	(void)ip;
	smb_numbers(got, n, &session, &tree);
	return smb(pool, 1, 2, session_setup(pool, BYTES(NOBODY)), session, 0);
}

static struct bytes share(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	struct text t = {.pool = pool}, path = {.pool = pool};
	struct bytes all;
	uint64_t session, tree;

	smb_numbers(got, n, &session, &tree);
	put_wide(&path, words(pool, "\\\\%s\\IPC$", ip));
	all = done(&path);
	put(&t, "\x09\0\0\0\x48\0", 6);
	put_number(&t, all.n, 2, false);
	put(&t, all.p, all.n);
	return smb(pool, 3, 3, done(&t), session, 0);
}

static struct bytes open_service(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	struct text t = {.pool = pool};
	uint64_t session, tree;

	(void)ip;
	smb_numbers(got, n, &session, &tree);
	put(&t, "\x39\0\0\0\2\0\0\0", 8);
	zeros(&t, 16);
	put_number(&t, 0x12019f, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 7, 4, false);
	put_number(&t, 1, 4, false);
	put_number(&t, 0, 4, false);
	put(&t, "\x78\0\x0c\0\0\0\0\0\0\0\0\0", 12);
	put_wide(&t, "srvsvc");
	return smb(pool, 5, 4, done(&t), session, tree);
}

static struct bytes rpc(struct pool *pool, int kind, int number, struct bytes body)
{
	struct text t = {.pool = pool};

	put(&t, "\5\0", 2);
	put_number(&t, (uint64_t)kind, 1, false);
	put(&t, "\3\x10\0\0\0", 5);
	put_number(&t, body.n + 16, 2, false);
	put_number(&t, 0, 2, false);
	put_number(&t, (uint64_t)number, 4, false);
	put(&t, body.p, body.n);
	return done(&t);
}

static struct bytes through_pipe(struct pool *pool, int number, const struct bytes *got, size_t n, struct bytes data)
{
	struct text t = {.pool = pool};
	uint64_t session, tree;
	char file[16] = {0};

	for (size_t i = 0; i < n; i++)
		if (got[i].n >= 18 && number_at(got[i], 16, 2) == 5) {
			if (got[i].n > 132)
				memcpy(file, got[i].p + 132, got[i].n - 132 < 16 ? got[i].n - 132 : 16);
			break;
		}
	smb_numbers(got, n, &session, &tree);
	put(&t, "\x39\0\0\0\x17\xc0\x11\0", 8);
	put(&t, file, 16);
	put_number(&t, 120, 4, false);
	put_number(&t, data.n, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 120, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 4096, 4, false);
	put_number(&t, 1, 4, false);
	put_number(&t, 0, 4, false);
	put(&t, data.p, data.n);
	return smb(pool, 11, number, done(&t), session, tree);
}

static struct bytes bind_service(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return through_pipe(pool, 5, got, n, rpc(pool, 11, 1, BYTES("\xb8\x10\xb8\x10\0\0\0\0\1\0\0\0\0\0\1\0"
		"\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88\3\0\0\0\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\0\x2b\x10\x48\x60\2\0\0\0")));
}

static struct bytes server_info(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	struct text stub = {.pool = pool}, name = {.pool = pool}, t = {.pool = pool};
	struct bytes all;

	put_wide(&name, words(pool, "\\\\%s", ip));
	zeros(&name, 2);
	all = done(&name);
	put_number(&stub, 0x20000, 4, false);
	put_number(&stub, all.n / 2, 4, false);
	put_number(&stub, 0, 4, false);
	put_number(&stub, all.n / 2, 4, false);
	put(&stub, all.p, all.n);
	zeros(&stub, (4 - all.n % 4) % 4);
	put_number(&stub, 101, 4, false);
	all = done(&stub);
	put_number(&t, all.n, 4, false);
	put(&t, "\0\0\x15\0", 4);
	put(&t, all.p, all.n);
	return through_pipe(pool, 6, got, n, rpc(pool, 0, 2, done(&t)));
}

/* ---- rsync ---- */

/* The name of the first folder that rsync offers. A greeting text before the list gives a wrong name, and then the answer
 * is only that there is no such folder. */
static struct bytes first_folder(const struct bytes *got, size_t n)
{
	struct bytes name = {0};

	if (n < 2)
		return name;
	name = got[1];
	for (size_t i = 0; i < name.n; i++)
		if (name.p[i] == '\n' || name.p[i] == '\t')
			name.n = i;
	while (name.n && strchr(" \r\v\f", *name.p))
		name.p++, name.n--;
	while (name.n && strchr(" \r\v\f", name.p[name.n - 1]))
		name.n--;
	return name.n && *name.p == '@' ? (struct bytes){0} : name;
}

static struct bytes open_folder(struct pool *pool, struct bytes hello, const struct bytes *got, size_t n)
{
	struct bytes folder = first_folder(got, n);

	return folder.n ? JOIN(pool, hello, folder, BYTES("\n")) : NO_BYTES;
}

static struct bytes open_old(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return open_folder(pool, BYTES("@RSYNCD: 29\n"), got, n);
}

static struct bytes open_new(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return open_folder(pool, BYTES("@RSYNCD: 31.0 md5\n"), got, n);
}

/* Only a folder that is open to everybody says OK. Where it wants a password, whatever comes next would count as one. To
 * hang up there sends none, but rsync still writes "auth failed" into its log, once. */
static bool opened(const struct bytes *got, size_t n)
{
	static const char ok[] = "@RSYNCD: OK\n";
	const size_t size = sizeof(ok) - 1;
	struct bytes last = n ? got[n - 1] : NO_BYTES;

	return last.n >= size && !memcmp(last.p + last.n - size, ok, size) && (last.n == size || last.p[last.n - size - 1] == '\n');
}

/* Asks to write into that folder, and sends nothing. By default it refuses. A folder that everybody may write to starts to
 * receive, gets nothing and ends; no file changes. */
static struct bytes write_here(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return opened(got, n) ? JOIN(pool, BYTES("--server\n.\n"), first_folder(got, n), BYTES("/\n\n")) : NO_BYTES;
}

/* Asks to read from that folder, without changing anything. */
static struct bytes read_here(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return opened(got, n) ? JOIN(pool, BYTES("--server\0--sender\0-ne.LsfxCIvu\0.\0"), first_folder(got, n), BYTES("/\0\0")) : NO_BYTES;
}

/* ---- the others ---- */

static struct bytes ldap(struct pool *pool, const char *base, struct bytes attributes)
{
	struct bytes zero = BYTES("\0");

	return DER(pool, 0x30, der(pool, 2, BYTES("\1")), DER(pool, 0x63, der(pool, 4, bytes(base)), der(pool, 10, zero), der(pool, 10, zero), der(pool, 2, zero), der(pool, 2, zero),
		der(pool, 1, zero), der(pool, 0x87, BYTES("objectClass")), der(pool, 0x30, attributes)));
}

static struct bytes root_entry(struct pool *pool)
{
	return ldap(pool, "", JOIN(pool, der(pool, 4, BYTES("*")), der(pool, 4, BYTES("+"))));
}

/* Names in Kerberos: how many parts, and the kind */
static struct bytes principal(struct pool *pool, const char *kind, struct bytes parts)
{
	return DER(pool, 0x30, DER(pool, 0xa0, der(pool, 2, (struct bytes){(char *)kind, 1})), DER(pool, 0xa1, der(pool, 0x30, parts)));
}

#define REALM "LAB-NOT-THERE"

/* "error": a ticket for a name that does not exist, in a realm that does not exist. No password goes with it.
 * "service": a ticket for the service of a realm that does not exist, with no name of a user and without the ticket that
 * it needs. MIT says at which step it stopped. */
static struct bytes kerberos(struct pool *pool, bool user)
{
	struct bytes realm = der(pool, 0x1b, BYTES(REALM)), name = JOIN(pool, der(pool, 0x1b, BYTES("krbtgt")), realm), zero = BYTES("\0\0\0\0\0");
	struct bytes who = user ? DER(pool, 0xa1, principal(pool, "\1", der(pool, 0x1b, BYTES("lab-not-there")))) : BYTES("");
	struct bytes body = DER(pool, 0x30, DER(pool, 0xa0, der(pool, 3, zero)), who, der(pool, 0xa2, realm), der(pool, 0xa3, principal(pool, "\2", name)),
		DER(pool, 0xa5, der(pool, 0x18, BYTES("20370101000000Z"))), DER(pool, 0xa7, der(pool, 2, BYTES("\1"))), DER(pool, 0xa8, DER(pool, 0x30, der(pool, 2, BYTES("\x12")))));

	return with_size(pool, 4, DER(pool, user ? 0x6a : 0x6c, DER(pool, 0x30, DER(pool, 0xa1, der(pool, 2, BYTES("\5"))), DER(pool, 0xa2, der(pool, 2, user ? BYTES("\x0a") : BYTES("\x0c"))), der(pool, 0xa4, body))));
}

static struct bytes snmp(struct pool *pool)
{
	static const struct bytes names[] = {/* description, kind, version of net-snmp, first installed package */
		{(char *)"\x2b\6\1\2\1\1\1\0", 8}, {(char *)"\x2b\6\1\2\1\1\2\0", 8}, {(char *)"\x2b\6\1\4\1\x8f\x65\x64\2\0", 10}, {(char *)"\x2b\6\1\2\1\x19\6\3\1\2\1", 11}};
	struct bytes zero = BYTES("\0"), all = BYTES("");

	for (int i = 0; i < 4; i++)
		all = JOIN(pool, all, DER(pool, 0x30, der(pool, 6, names[i]), der(pool, 5, BYTES(""))));
	return DER(pool, 0x30, der(pool, 2, BYTES("\1")), der(pool, 4, BYTES("public")), DER(pool, 0xa0, der(pool, 2, BYTES("\1")), der(pool, 2, zero), der(pool, 2, zero), der(pool, 0x30, all)));
}

/* Asks for the version, which NRPE tells every address that may ask */
static struct bytes nrpe(struct pool *pool)
{
	char body[1036] = "\0\2\0\1\0\0\0\0\0\0_NRPE_CHECK"; /* 10 bytes of head, 1024 of text and 2 more */
	uint32_t crc = 0xffffffff;

	for (size_t i = 0; i < sizeof(body); i++) {
		crc ^= (unsigned char)body[i];
		for (int k = 0; k < 8; k++)
			crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
	}
	crc = ~crc;
	for (int i = 0; i < 4; i++)
		body[4 + i] = (char)(crc >> (24 - 8 * i));
	return copy(pool, body, sizeof(body));
}

static void mosquitto(struct maker *m)
{
	static const char signs[] = "0123456789abcdef";
	unsigned char random[4] = {0};
	char name[8];
	struct bytes connect;

	RAND_bytes(random, sizeof(random)); /* a used name would throw out its owner */
	for (int i = 0; i < 8; i++)
		name[i] = signs[random[i / 2] >> (i % 2 ? 0 : 4) & 15];
	connect = JOIN(m->pool, BYTES("\x10\x14\0\4MQTT\4\2\0\x3c\0\x08"), ((struct bytes){name, 8}));
	question(m, "version");
	step(m, SEND, connect);
	say(m, "\x82\x18\0\1\0\x13$SYS/broker/version\0");
	question(m, "uptime");
	step(m, SEND, connect);
	say(m, "\x82\x17\0\1\0\x12$SYS/broker/uptime\0");
	question(m, "first");
	say(m, "\xc0");
}

static void imap(struct maker *m, bool tls)
{
	struct text deep = {.pool = m->pool};

	put_words(&deep, "e NOOP ");
	for (int i = 0; i < 300; i++)
		put(&deep, "(", 1);
	put_words(&deep, "\r\n");
	question(m, "capability");
	if (tls)
		step(m, TLS, NO_BYTES);
	wait_first(m);
	say(m, "a CAPABILITY\r\n");
	say(m, "b ID NIL\r\n");
	say(m, "d NOOP ((a))\r\n");
	step(m, SEND, done(&deep));
	say(m, "c LOGOUT\r\n");
}

static void pop(struct maker *m, bool tls)
{
	question(m, "capa");
	if (tls)
		step(m, TLS, NO_BYTES);
	wait_first(m);
	say(m, "CAPA\r\n");
	say(m, "QUIT\r\n");
}

static void ftp(struct maker *m)
{
	question(m, "banner");
	wait_first(m);
	say(m, "SYST\r\n");
	say(m, "FEAT\r\n");
	say(m, "HELP\r\n");
	say(m, "QUIT\r\n");
}

static void mail(struct maker *m)
{
	question(m, "ehlo");
	wait_first(m);
	say(m, "EHLO lab.test\r\n");
	say(m, "HELP\r\n");
	say(m, "QUIT\r\n");
	question(m, "literal");
	wait_first(m);
	say(m, "EHLO [300.1.1.1]\r\n");
	say(m, "EHLO [010.1.1.1]\r\n");
	say(m, "QUIT\r\n");
	question(m, "chunk");
	wait_first(m);
	say(m, "EHLO lab.test\r\n");
	say(m, "BDAT 0 LAST\r\n");
	say(m, "BDAT 20000000 LAST\r\n");
	library(m, true);
}

/* The questions of one port, as a table: what does not need more than a few words */
struct simple {
	int port;
	const char *name;
	bool waits; /* the server speaks first */
	struct bytes says[3];
};

#define B(literal) {(char *)(literal), sizeof(literal) - 1}
#define STREAM "<?xml version='1.0'?><stream:stream to='lab.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
#define SIP(kind, more) "OPTIONS sip:lab SIP/2.0\r\nVia: SIP/2.0/" kind " lab;branch=z9hG4bK1" more "Max-Forwards: 0\r\nContent-Length: 0\r\n\r\n"
#define SIP_TCP SIP("TCP", "\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\n")
#define SIP_UDP SIP("UDP", ";rport\r\nFrom: <sip:lab@lab>;tag=1\r\nTo: <sip:lab@lab>\r\nCall-ID: 1@lab\r\nCSeq: 1 OPTIONS\r\nContact: <sip:lab@lab>\r\n")
#define POSTGRES "\0\0\0\x08\0\4\0\0" /* asks for protocol 4.0; the refusal names the line of the source code */

static const struct simple simple[] = {
	{22, "banner", true, {{0}}},
	{22, "key exchange", true, {B("SSH-2.0-lab\r\n")}},
	{2222, "banner", true, {{0}}},
	{23, "banner", true, {B("\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x1f\xff\xfc\x21\xff\xfc\x22\xff\xfc\x01\xff\xfd\x03")}},
	{119, "banner", true, {B("CAPABILITIES\r\n"), B("QUIT\r\n")}},
	/* The administration of Kerberos: a call that does nothing (number 0), in the old way to sign in and with nothing in it. One without the fix writes a line to its log. */
	{749, "flavour", false, {B("\x80\0\0\x28\x11\x11\x11\x11\0\0\0\0\0\0\0\2\0\0\x08\x40\0\0\0\2\0\0\0\0\0\4\x93\xe1\0\0\0\0\0\0\0\0\0\0\0\0")}},
	{783, "ping", false, {B("PING SPAMC/1.2\r\n\r\n")}},
	{783, "headers", false, {B("HEADERS SPAMC/1.2\r\nContent-length: 59\r\n\r\nFrom: lab@lab.test\r\nTo: lab@lab.test\r\nSubject: lab\r\n\r\nlab\r\n")}},
	{2181, "srvr", false, {B("srvr")}},
	{2181, "envi", false, {B("envi")}},
	{3306, "greeting", true, {{0}}},
	{3310, "version", false, {B("zVERSION\0")}},
	{3493, "ver", false, {B("VER\n"), B("LOGOUT\n")}},
	{3690, "greeting", true, {{0}}},
	{4222, "info", true, {{0}}},
	{4730, "version", false, {B("version\n")}},
	{4949, "version", true, {B("version\n"), B("quit\n")}},
	{5222, "stream", false, {B(STREAM)}},
	{5432, "startup", false, {B(POSTGRES)}},
	{6432, "startup", false, {B(POSTGRES)}},
	{3551, "status", false, {B("\0\6status")}},
	{9418, "error", false, {B("002agit-upload-pack /\0host=lab\0\0version=2\0")}},
	{5672, "header", false, {B("AMQP\0\0\x09\1")}},
	{5900, "security", true, {B("RFB 003.008\n")}},
	{5901, "security", true, {B("RFB 003.008\n")}},
	{5060, "options", false, {B(SIP_TCP)}},
	{5070, "options", false, {B(SIP_TCP)}},
	{6379, "info", false, {B("INFO server\r\n"), B("QUIT\r\n")}},
	{6600, "banner", true, {{0}}},
	{6667, "version", true, {B("NICK lab\r\nUSER lab 0 * :lab\r\n"), B("VERSION\r\n"), B("QUIT\r\n")}},
	{10050, "version", false, {B("ZBXD\1\x0d\0\0\0\0\0\0\0agent.version")}},
	{11211, "version", false, {B("version\r\n"), B("stats\r\n"), B("quit\r\n")}},
	{11300, "stats", false, {B("stats\r\n"), B("quit\r\n")}},
	{1433, "prelogin", false, {B("\x12\1\0\x29\0\0\0\0\0\0\x15\0\6\1\0\x1b\0\1\2\0\x1c\0\1\3\0\x1d\0\4\xff\0\0\0\0\0\0\2\0\0\0\0\0")}},
	{135, "banner", true, {{0}}},
};

/* Paths that are asked at the usual port of a program */
struct paths {
	int port;
	const char *paths[7];
};

static const struct paths web[] = {
	{80, {"/", "/lab-not-there", "/lab.phps", "/icons/README.html", "/icons/ubuntu-logo.png", "/icons/openlogo-75.png"}},
	{631, {"/", "/cups.css"}},
	{2379, {"/version"}},
	{3128, {"/", "/squid-internal-static/icons/SN.png"}},
	{5000, {"/v2/"}},
	{8000, {"/status-json.xsl", "/style.css"}},
	{8080, {"/", "/lab-not-there", "/lab.phps"}},
	{8086, {"/ping"}},
	{8118, {"http://config.privoxy.org/"}},
	{9090, {"/version", "/", "/cockpit/static/login.css", "/cockpit/login"}},
	{9091, {"/transmission/rpc", "/transmission/web/index.html"}},
	{9092, {"/transmission/rpc", "/transmission/web/index.html"}},
	{9095, {"/", "/cockpit/static/login.css", "/cockpit/login"}},
	{9100, {"/metrics"}},
	{15672, {"/", "/js/tmpl/connection.ejs", "/js/tmpl/overview.ejs"}},
	{6081, {"/"}},
	{8200, {"/"}},
	{8222, {"/"}},
	{8404, {"/"}},
	{8888, {"/"}},
};

struct questions questions_for(struct pool *pool, const char *ip, int port)
{
	struct maker maker = {.pool = pool}, *m = &maker;
	struct bytes version = dns(pool, "version.bind", TEXT_CH, true);

	for (size_t i = 0; i < sizeof(web) / sizeof(*web); i++)
		if (web[i].port == port)
			for (int k = 0; web[i].paths[k]; k++)
				page(m, ip, web[i].paths[k], false);
	for (size_t i = 0; i < sizeof(simple) / sizeof(*simple); i++)
		if (simple[i].port == port) {
			question(m, simple[i].name);
			if (simple[i].waits)
				wait_first(m);
			for (int k = 0; k < 3 && simple[i].says[k].p; k++)
				step(m, SEND, simple[i].says[k]);
		}
	switch (port) {
	case 80:
	case 8080:
		allowed(m);
		heads(m);
		tomcat(m);
		if (port == 80)
			varnish(m);
		break;
	case 6081:
		varnish(m);
		break;
	case 3128:
		squid(m);
		break;
	case 443:
	case 8443:
		for (const char *const *path = (const char *const[]){"/", "/lab-not-there", "/icons/README.html", "/icons/ubuntu-logo.png", "/icons/openlogo-75.png", NULL}; *path; path++)
			page(m, ip, *path, true);
		library(m, false);
		break;
	case 21:
		ftp(m);
		question(m, "quoted");
		wait_first(m);
		say(m, "NOOP\r\n");
		say(m, "\"NOOP\"\r\n");
		say(m, "QUIT\r\n");
		break;
	case 2121:
		ftp(m);
		break;
	case 25:
		mail(m);
		break;
	case 465:
		question(m, "ehlo");
		step(m, TLS, NO_BYTES);
		wait_first(m);
		say(m, "EHLO lab.test\r\n");
		say(m, "HELP\r\n");
		say(m, "QUIT\r\n");
		library(m, false);
		break;
	case 53:
	case 5301:
	case 5302:
		question(m, "version");
		step(m, SEND, version);
		if (port == 53) {
			question(m, "authors");
			step(m, SEND, dns(pool, "authors.bind", TEXT_CH, true));
			question(m, "class");
			step(m, SEND, dns(pool, "localhost", BYTES("\0\1\0\xfe"), true));
			question(m, "any");
			step(m, SEND, dns(pool, "localhost", BYTES("\0\xff\0\1"), true));
			odd_names(m);
		}
		if (port != 5302)
			crowd(m);
		break;
	case 853:
		question(m, "version");
		step(m, TLS, NO_BYTES);
		step(m, SEND, version);
		padding(m);
		break;
	case 110:
	case 995:
		pop(m, port == 995);
		break;
	case 143:
	case 993:
		imap(m, port == 993);
		break;
	case 88:
		question(m, "service");
		step(m, SEND, kerberos(pool, false));
		question(m, "error");
		step(m, SEND, kerberos(pool, true));
		break;
	case 389:
		question(m, "rootdse");
		step(m, SEND, root_entry(pool));
		question(m, "monitor");
		step(m, SEND, ldap(pool, "cn=Monitor", der(pool, 4, BYTES("monitoredInfo"))));
		break;
	case 636:
		question(m, "rootdse");
		step(m, TLS, NO_BYTES);
		step(m, SEND, root_entry(pool));
		break;
	case 445:
		question(m, "ntlm");
		smb_start(m);
		signing(m);
		question(m, "comment");
		smb_start(m);
		build(m, as_nobody);
		build(m, share);
		build(m, open_service);
		build(m, bind_service);
		build(m, server_info);
		break;
	case 873:
		question(m, "greeting");
		wait_first(m);
		question(m, "refusal");
		wait_first(m);
		say(m, "@RSYNCD: 29\n#list\n");
		step(m, AGAIN, NO_BYTES);
		wait_first(m);
		build(m, open_old);
		build(m, write_here);
		question(m, "rule");
		wait_first(m);
		say(m, "@RSYNCD: 29\n#list\n");
		step(m, AGAIN, NO_BYTES);
		wait_first(m);
		build(m, open_new);
		build(m, read_here);
		say(m, "\3md5\x10\0\0\7\x08\0\0\0lab rule\0\0\0\0"); /* no version knows this rule, so the request ends before any file is looked at */
		break;
	case 1883:
		mosquitto(m);
		break;
	case 3389:
		question(m, "ntlm");
		say(m, "\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\3\0\0\0"); /* says that it knows TLS and CredSSP */
		step(m, TLS, NO_BYTES);
		step(m, SEND, DER(pool, 0x30, DER(pool, 0xa0, der(pool, 2, BYTES("\6"))), DER(pool, 0xa1, DER(pool, 0x30, DER(pool, 0x30, DER(pool, 0xa0, der(pool, 4, BYTES(NTLM_BYTES))))))));
		break;
	case 5666:
		question(m, "version");
		step(m, ANONYMOUS_TLS, NO_BYTES);
		step(m, SEND, nrpe(pool));
		break;
	case 64738:
		question(m, "version");
		step(m, TLS, NO_BYTES);
		wait_first(m);
		break;
	case 5985:
		question(m, "ntlm");
		step(m, SEND, bytes(words(pool, "POST /wsman HTTP/1.1\r\nHost: %s\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n", ip, base64(pool, BYTES(NTLM_BYTES)).p)));
		break;
	}
	if (!maker.out.n) {
		question(m, "banner");
		wait_first(m);
	}
	return maker.out;
}

bool question_for_udp(struct pool *pool, int port, struct question *out)
{
	struct maker maker = {.pool = pool}, *m = &maker;

	switch (port) {
	case 53:
	case 5301:
	case 5302:
		question(m, "version");
		step(m, SEND, dns(pool, "version.bind", TEXT_CH, false));
		break;
	case 69:
		question(m, "read");
		say(m, "\0\1lab-not-there\0octet\0");
		break;
	case 111:
		question(m, "dump");
		say(m, "\x12\x34\x56\x78\0\0\0\0\0\0\0\2\0\1\x86\xa0\0\0\0\2\0\0\0\4\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
		break;
	case 123:
		question(m, "readvar");
		say(m, "\x16\2\0\1\0\0\0\0\0\0\0\0");
		break;
	case 161:
		question(m, "sysdescr");
		step(m, SEND, snmp(pool));
		break;
	case 64738:
		question(m, "ping");
		say(m, "\0\0\0\0lab12345");
		break;
	case 1900:
		question(m, "search");
		say(m, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n");
		break;
	case 3478:
		question(m, "binding");
		say(m, "\0\1\0\0\x21\x12\xa4\x42lab123456789");
		break;
	case 5060:
	case 5070:
		question(m, "options");
		say(m, SIP_UDP);
		break;
	case 1812:
		question(m, "status");
		say(m, "\x0c\1\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
		break;
	case 5353:
		question(m, "services");
		say(m, "\0\0\0\0\0\1\0\0\0\0\0\0\x09_services\7_dns-sd\4_udp\5local\0\0\x0c\0\1");
		break;
	default:
		return false;
	}
	*out = maker.out.in[0];
	return true;
}

/* Not for everybody: guards write down the key exchange that stops and the unknown name; SNMP needs the word "public",
 * which works like a password that everybody knows; a printer may print what comes to port 9100; the filter for spam may
 * learn from the mail; a forbidden page looks like a failed login to fail2ban; rsync names a line of its source code only
 * when it refuses to let us write. */
bool is_careful(int port, const char *name)
{
	static const struct {
		int port;
		const char *name;
	} careful[] = {
		{22, "key exchange"}, {88, "error"}, {161, "sysdescr"}, {9100, "http /metrics"}, {783, "headers"}, {873, "refusal"}, {873, "rule"}, {80, "http /lab.phps"},
		{8080, "http /lab.phps"}, {3128, "transfer"}, {3128, "gopher"}, {3128, "http /squid-internal-static/icons/SN.png"}, {445, "comment"},
	};

	for (size_t i = 0; i < sizeof(careful) / sizeof(*careful); i++)
		if (careful[i].port == port && !strcmp(careful[i].name, name))
			return true;
	return false;
}

int same_server(int port)
{
	return port == 993 ? 143 : port == 995 ? 110 : port == 465 ? 25 : 0;
}

static bool seen(int port, const char *pattern, const struct answer *answers, size_t n)
{
	for (size_t i = 0; i < n; i++)
		for (size_t k = 0; answers[i].port == port && k < answers[i].n; k++)
			if (has(pattern, answers[i].parts[k]))
				return true;
	return false;
}

/* Some questions are asked only when an earlier answer at the same port shows that the program is there. A web server
 * before Tomcat would write its three down as bad. Strict guards count each visit to a mail server that ends without a
 * login, and five are too many. So there nothing is asked twice. */
bool is_needed(int port, const char *name, const struct answer *answers, size_t n)
{
#define HEAD "\\AHTTP/1\\.1 (?:(?!\\r?\\n\\r?\\n).)*?\\nServer: "
#define TOMCAT "(?is)\\A(?!.*\\n(?:Server|Via|Age|X-Varnish|X-Cache):).*(?:Apache Tomcat/|<title>Apache Tomcat</title>)"
#define VARNISH "\\(Varnish/|\\nX-Varnish:"
	static const struct {
		const char *name, *pattern;
	} only[] = {
		{"padding", "unbound \\d"}, {"crowd", "unbound 1\\.13\\.1"}, {"heads", HEAD "nginx"}, {"allowed", HEAD "Apache/2\\.4\\.(?:2[89]|[3-9]\\d|\\d{3})\\b"}, {"literal", "Exim"}, {"chunk", "Postfix"},
		{"chunked", TOMCAT}, {"short", TOMCAT}, {"range", TOMCAT}, {"two hosts", VARNISH}, {"no host", VARNISH}, {"http /js/tmpl/connection.ejs", "RabbitMQ"}, {"http /js/tmpl/overview.ejs", "RabbitMQ"},
	};
	int other = same_server(port);

	if (!strcmp(name, "allowed") && seen(port, "\\nServer: Apache/(?:1|2\\.[0-3]|2\\.4\\.(?:\\d|1\\d|2[0-7])\\b)", answers, n))
		return false; /* an older one stands before it or behind it */
	for (size_t i = 0; i < sizeof(only) / sizeof(*only); i++)
		if (!strcmp(only[i].name, name))
			return seen(port, only[i].pattern, answers, n);
	if (starts_with(name, "library") && (port == 25 || port == 465)) /* only Postfix names its release, and nobody uses an answer without that */
		return seen(port, name[7] == 0 ? "Postfix \\((?:Ubuntu|Debian)" : name[8] == 'z' ? "Postfix \\(Debian/GNU\\)" : "Postfix \\(Debian\\)", answers, n);
	return !(other && seen(other, "Dovecot|^220 |^\\+OK|^\\* OK", answers, n));
}
