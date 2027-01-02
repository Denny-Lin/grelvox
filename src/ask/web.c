/* Web servers, and programs with a web page */
#include "ask.h"

#include <string.h>

static struct bytes get(struct pool *pool, const char *ip, const char *path)
{
	bool six = strchr(ip, ':') != NULL;

	return bytes(words(
		pool,
		"GET %s HTTP/1.1\r\nHost: %s%s%s\r\nUser-Agent: grelvox\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		path, six ? "[" : "", ip, six ? "]" : ""));
}

static void page(struct maker *m, const char *path, bool tls)
{
	question(m, words(m->pool, "http %s", path));
	if (tls)
		step(m, TLS, NO_BYTES);
	step(m, SEND, get(m->pool, m->ip, path));
}

#define HOST "\r\nHost: lab.invalid\r\nUser-Agent: grelvox\r\nConnection: close\r\n"

/* Apache itself answers OPTIONS for any name; PHP inside it says that the file is not there. With
 * Max-Forwards PHP-FPM is not asked. Before 2.4.28 the answer could hold a piece of memory
 * (CVE-2017-9798), so it is asked only where a newer version shows: see is_needed(). */
static void allowed(struct maker *m)
{
	question(m, "allowed");
	say(m, "OPTIONS /lab-not-there HTTP/1.1" HOST "Max-Forwards: 0\r\n\r\n");
	step(m, AGAIN, NO_BYTES);
	say(m, "OPTIONS /lab-not-there.phar HTTP/1.1" HOST "Max-Forwards: 0\r\n\r\n");
}

/* A fixed nginx writes one line about a bad request for it, which is far from what a guard blocks.
 * Two requests of the same size: few long lines, then a thousand short ones. Each has its own name,
 * for a program in front can make one line of many with the same name. "TE" has a meaning. For
 * Squid a name that cannot exist. */
static void heads(struct maker *m)
{
	static const char signs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	struct text few = { .pool = m->pool }, many = { .pool = m->pool };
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

/* Three pairs for Tomcat: a body in pieces with HTTP/1.0, HEAD without a version of HTTP, and a
 * part of a page for HEAD. */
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

/* The pages that are asked for at the usual port of a program */
struct paths {
	int port;
	const char *paths[7];
};

static const struct paths pages[] = {
	{ 80,
	  { "/", "/lab-not-there", "/lab.phps", "/icons/README.html", "/icons/ubuntu-logo.png",
	    "/icons/openlogo-75.png" } },
	{ 631, { "/", "/cups.css" } },
	{ 2379, { "/version" } },
	{ 3128, { "/", "/squid-internal-static/icons/SN.png" } },
	{ 5000, { "/v2/" } },
	{ 8000, { "/status-json.xsl", "/style.css" } },
	{ 8080, { "/", "/lab-not-there", "/lab.phps" } },
	{ 8086, { "/ping" } },
	{ 8118, { "http://config.privoxy.org/" } },
	{ 9090, { "/version", "/", "/cockpit/static/login.css", "/cockpit/login" } },
	{ 9091, { "/transmission/rpc", "/transmission/web/index.html" } },
	{ 9092, { "/transmission/rpc", "/transmission/web/index.html" } },
	{ 9095, { "/", "/cockpit/static/login.css", "/cockpit/login" } },
	{ 9100, { "/metrics" } },
	{ 15672, { "/", "/js/tmpl/connection.ejs", "/js/tmpl/overview.ejs" } },
	{ 6081, { "/" } },
	{ 8200, { "/" } },
	{ 8222, { "/" } },
	{ 8404, { "/" } },
	{ 8888, { "/" } },
};

void ask_pages(struct maker *m, int port)
{
	for (size_t i = 0; i < sizeof(pages) / sizeof(*pages); i++)
		if (pages[i].port == port)
			for (int k = 0; pages[i].paths[k]; k++)
				page(m, pages[i].paths[k], false);
}

void ask_web(struct maker *m)
{
	allowed(m);
	heads(m);
	tomcat(m);
}

void ask_web_80(struct maker *m)
{
	ask_web(m);
	varnish(m);
}

void ask_varnish(struct maker *m)
{
	varnish(m);
}

void ask_squid(struct maker *m)
{
	squid(m);
}

void ask_web_tls(struct maker *m)
{
	static const char *const paths[] = { "/", "/lab-not-there", "/icons/README.html",
					     "/icons/ubuntu-logo.png", "/icons/openlogo-75.png" };

	for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++)
		page(m, paths[i], true);
	ask_library(m, false);
}
