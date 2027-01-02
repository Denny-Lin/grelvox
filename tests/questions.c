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

int main(int argc, char **argv)
{
	struct pool pool = { 0 };

	for (int i = 2; i < argc; i++) {
		int port = atoi(argv[i]);
		struct questions all = questions_for(&pool, argv[1], port);
		struct question udp;

		for (size_t q = 0; q < all.n; q++) {
			printf("tcp %d%s %s |", port,
			       is_careful(port, all.in[q].name) ? " careful" : "", all.in[q].name);
			for (size_t k = 0; k < all.in[q].n; k++)
				print_step(&pool, &all.in[q].steps[k], argv[1], port);
			putchar('\n');
		}
		if (question_for_udp(&pool, port, &udp)) {
			printf("udp %d%s %s |", port, is_careful(port, udp.name) ? " careful" : "",
			       udp.name);
			for (size_t k = 0; k < udp.n; k++)
				print_step(&pool, &udp.steps[k], argv[1], port);
			putchar('\n');
		}
	}
	drop(&pool);
	return 0;
}
