/* Names (DNS) */
#include "ask.h"

#include <string.h>

static struct bytes dns(struct pool *pool, const char *name, struct bytes kind, bool tcp)
{
	struct text t = { .pool = pool };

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

/* They are about a name in the class CH, which BIND answers to everybody, so it never writes down
 * that it refused a stranger. */
static struct bytes authors(struct pool *pool, int records, struct bytes rest)
{
	struct text t = { .pool = pool };

	put(&t, "\x12\x34\0\0\0\1\0\0\0\0", 10);
	put_number(&t, (uint64_t)records, 2, true);
	put(&t, "\7authors\4bind\0\0\x10\0\3", 18);
	put(&t, rest.p, rest.n);
	return with_size(pool, 2, done(&t));
}

static void odd_names(struct maker *m)
{
	struct text chain = { .pool = m->pool };
	static const int places[] = { 12, 30, 46, 62 }; /* each name points to the one before */
	struct bytes all;

	for (int i = 0; i < 4; i++) {
		put_number(&chain, (uint64_t)(0xc000 + places[i]), 2, true);
		put(&chain, "\0\x10\0\3\0\0\0\0\0\4\3aaa", 14);
	}
	all = done(&chain);
	question(m, "chain");
	step(m, SEND, authors(m->pool, 3, (struct bytes){ all.p, all.n / 4 * 3 }));
	step(m, SEND, authors(m->pool, 4, all));
	question(m, "labels");
	for (int labels = 1; labels >= 0; labels--) {
		struct text t = { .pool = m->pool };

		put(&t, "\0\0\x2e\0\3\0\0\0\0\0\x55\0\x10\x0d", 14);
		put_number(&t, (uint64_t)labels, 1, true);
		put(&t, "\0\0\0\0\x70\0\0\0\x60\0\0\0\0\1\1a\0", 17);
		zeros(&t, 64);
		step(m, SEND, authors(m->pool, 1, done(&t)));
	}
}

/* Asks for the address of localhost, with empty options and then the wish for an answer of even
 * length (RFC 7830) */
static struct bytes padded(struct pool *pool, int number, int before, bool wish)
{
	struct text t = { .pool = pool };

	put_number(&t, (uint64_t)number, 2, true);
	put(&t, "\1\0\0\1\0\0\0\0\0\1\x09localhost\0\0\1\0\1\0\0\x29\x04\xd0\0\0\0\0", 34);
	put_number(&t, (uint64_t)(4 * (before + wish)), 2, true);
	for (int i = 0; i < before; i++)
		put(&t, "\xfd\xe9\0\0", 4);
	if (wish)
		put(&t, "\0\x0c\0\0", 4);
	return with_size(pool, 2, done(&t));
}

/* A fixed Unbound reads only the first 100 options (CVE-2026-41292). The wish stands at place 100,
 * then at 101. Before that comes the version, in the same connection, so that most often one server
 * answers all, and a question without the wish: some programs make every answer even. */
static void padding(struct maker *m)
{
	question(m, "padding");
	step(m, TLS, NO_BYTES);
	step(m, SEND,
	     JOIN(m->pool, dns(m->pool, "version.bind", TEXT_CH, true),
		  padded(m->pool, 0x1235, 0, false), padded(m->pool, 0x1236, 99, true),
		  padded(m->pool, 0x1237, 100, true)));
}

/* Asks for localhost with many empty options, and with one at the end that only servers send.
 * Unbound refuses that one where it reads it. */
static struct bytes crowded(struct pool *pool, int number, int before, bool broken)
{
	struct text t = { .pool = pool };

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

static void version(struct maker *m)
{
	question(m, "version");
	step(m, SEND, dns(m->pool, "version.bind", TEXT_CH, true));
}

void ask_dns(struct maker *m)
{
	version(m);
	question(m, "authors");
	step(m, SEND, dns(m->pool, "authors.bind", TEXT_CH, true));
	question(m, "class");
	step(m, SEND, dns(m->pool, "localhost", BYTES("\0\1\0\xfe"), true));
	question(m, "any");
	step(m, SEND, dns(m->pool, "localhost", BYTES("\0\xff\0\1"), true));
	odd_names(m);
	crowd(m);
}

void ask_dns_5301(struct maker *m)
{
	version(m);
	crowd(m);
}

void ask_dns_version(struct maker *m)
{
	version(m);
}

void ask_dns_tls(struct maker *m)
{
	question(m, "version");
	step(m, TLS, NO_BYTES);
	step(m, SEND, dns(m->pool, "version.bind", TEXT_CH, true));
	padding(m);
}

void ask_dns_udp(struct maker *m)
{
	question(m, "version");
	step(m, SEND, dns(m->pool, "version.bind", TEXT_CH, false));
}
