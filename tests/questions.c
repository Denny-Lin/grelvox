/* Prints every question as it is sent, for questions.py
 *
 *   tests/questions ADDRESS PORT... */
#include "../src/grelvox.h"

#include <stdlib.h>
#include <string.h>

/* Answers as they could come, so that the later steps have something to read. questions.py has the
 * same. */
static size_t sample(struct pool *pool, int port, struct bytes *got)
{
	size_t n = 0;

	if (port == 873) {
		got[n++] = BYTES("@RSYNCD: 31.0 sha512\n");
		got[n++] = BYTES("pub  \tfiles\nother\t\n@RSYNCD: EXIT\n");
		got[n++] = BYTES("@RSYNCD: 31.0 sha512\n");
		got[n++] = BYTES("hello\n@RSYNCD: OK\n");
		return n;
	}
	/* of SMB: command, number of the share, number of the session */
	for (int command = 0; command < 6; command++) {
		struct text t = { .pool = pool };

		put(&t, "\0\0\0\0\xfeSMB\0\0\0\0\0\0\0\0", 16);
		put_number(&t, (uint64_t)command, 2, false);
		put(&t, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 22);
		put_number(&t, command < 3 ? 0 : (uint64_t)(0x100 + command), 4, false);
		put_number(&t, command ? 0x1122334455667788 : 0, 8, false);
		for (int i = 0; i < 100; i++)
			put_number(&t, (uint64_t)i, 1, false);
		got[n++] = done(&t);
	}
	return n;
}

static void print_step(struct pool *pool, const struct step *step, const char *ip, int port)
{
	static const char *const kinds[] = { "send", "wait", "again", "tls", "anonymous", "send" };
	struct bytes got[8], data = step->data;

	if (step->kind == BUILD)
		data = step->build(pool, ip, got, sample(pool, port, got));
	printf(" %s", kinds[step->kind]);
	if (data.p)
		printf(":%s", base64(pool, data).p);
}

/* Which questions are asked after each of these answers, at the same port and at the other port of
 * the same server. questions.py has the same. */
static void print_needed(int port, const char *name)
{
	const struct bytes said[] = {
		BYTES("220 a ESMTP Postfix (Ubuntu)\r\n"),
		BYTES("220 a ESMTP Postfix (Debian/GNU)\r\n"),
		BYTES("220 a ESMTP Postfix (Debian)\r\n"),
		BYTES("220 a ESMTP Postfix\r\n"),
		BYTES("220 a ESMTP Exim 4.95\r\n"),
		BYTES("+OK Dovecot ready.\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nServer: Apache/2.4.6 (CentOS)\r\n\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nServer: Apache\r\nLast-Modified: Thu, 04 Apr 2024 19:54:06 GMT\r\n\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nServer: Apache\r\nLast-Modified: Thu, 06 Apr 2017 19:54:06 GMT\r\n\r\n"),
		BYTES("HTTP/1.1 404 Not Found\r\nServer: Apache\r\nLast-Modified: Thu, 04 Apr 2024 19:54:06 GMT\r\n\r\n"),
		BYTES("HTTP/1.1 404 \r\n\r\n<h3>Apache Tomcat/10.1.40 (Debian)</h3>"),
		BYTES("HTTP/1.1 200 OK\r\nX-Varnish: 2\r\n\r\n"),
		BYTES("HTTP/1.1 200 OK\r\nserver: Cowboy\r\n\r\n<title>RabbitMQ Management</title>"),
		BYTES("unbound 1.13.1"),
		BYTES("unbound 1.19.2"),
		BYTES("SSH-2.0-OpenSSH_9.7\r\n"),
	};

	printf("needed %d %s | ", port, name);
	for (size_t i = 0; i < sizeof(said) / sizeof(*said); i++) {
		struct bytes part = said[i];
		struct answer here = { .port = port, .question = "http /", .parts = &part, .n = 1 };
		struct answer picture = here, there = here;

		picture.question = "http /icons/openlogo-75.png";
		there.port = same_server(port);
		printf("%d%d%d", is_needed(port, name, &here, 1),
		       is_needed(port, name, &picture, 1), is_needed(port, name, &there, 1));
	}
	putchar('\n');
}

int main(int argc, char **argv)
{
	struct pool pool = { 0 };

	for (int i = 2; i < argc; i++) {
		int port = atoi(argv[i]);
		struct questions all = questions_for(&pool, argv[1], port);
		struct questions udp = questions_for_udp(&pool, port);

		for (size_t q = 0; q < all.n; q++) {
			printf("tcp %d%s %s |", port,
			       is_careful(port, all.in[q].name) ? " careful" : "", all.in[q].name);
			for (size_t k = 0; k < all.in[q].n; k++)
				print_step(&pool, &all.in[q].steps[k], argv[1], port);
			putchar('\n');
		}
		for (size_t q = 0; q < udp.n; q++) {
			printf("udp %d%s %s |", port,
			       is_careful(port, udp.in[q].name) ? " careful" : "", udp.in[q].name);
			for (size_t k = 0; k < udp.in[q].n; k++)
				print_step(&pool, &udp.in[q].steps[k], argv[1], port);
			putchar('\n');
		}
		for (size_t q = 0; q < all.n; q++)
			print_needed(port, all.in[q].name);
	}
	drop(&pool);
	return 0;
}
