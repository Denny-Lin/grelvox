/* Shows what would be asked */
#include "work.h"

#include <ctype.h>

static void print_bytes(struct bytes data)
{
	for (size_t i = 0; i < data.n && i < 60; i++)
		if (isprint((unsigned char)data.p[i]) && data.p[i] != '\\')
			putchar(data.p[i]);
		else
			printf("\\x%02x", (unsigned char)data.p[i]);
	if (data.n > 60)
		printf("... (%zu bytes)", data.n);
}

static size_t count_udp(const struct work *w)
{
	struct pool pool = { 0 };
	size_t n = 0;

	for (size_t i = 0; i < w->n_udp_ports; i++) {
		struct questions all = questions_for_udp(&pool, w->udp_ports[i]);
		bool asked = false;

		for (size_t k = 0; k < all.n; k++)
			asked = asked || w->options.level > 1 ||
				!is_careful(w->udp_ports[i], all.in[k].name);
		n += asked;
	}
	drop(&pool);
	return n;
}

static void print_question(const struct work *w, int port, bool udp,
			   const struct question *question)
{
	static const char *const kinds[] = { "send ",	      "wait",
					     "connect again", "start TLS",
					     "start TLS",     "send what fits to the answer" };

	if (w->options.level < 2 && is_careful(port, question->name))
		return;
	printf("%d/%s  %s\n", port, udp ? "udp" : "tcp", question->name);
	for (size_t i = 0; w->verbose && i < question->n; i++) {
		printf("    %s", kinds[question->steps[i].kind]);
		if (question->steps[i].kind == SEND)
			print_bytes(question->steps[i].data);
		putchar('\n');
	}
}

/* Whether such a port only gets a connection that waits for a greeting */
static bool is_only_greeting(const struct questions *all)
{
	return all->n == 1 && all->in[0].n == 1 && all->in[0].steps[0].kind == WAIT;
}

void dry_run(const struct work *w)
{
	struct pool pool = { 0 };
	size_t few = 0;

	printf("%zu address%s, at each of them %zu TCP ports. What is asked where a port is open, and at %zu ports with UDP:\n",
	       w->targets.n, w->targets.n == 1 ? "" : "es", w->n_ports, count_udp(w));
	for (size_t i = 0; i < w->n_ports; i++) {
		struct questions all = questions_for(&pool, w->targets.in[0].ip, w->ports[i]);

		if (w->n_ports > 1000 && is_only_greeting(&all)) { /* -p - */
			few++;
			continue;
		}
		for (size_t k = 0; k < all.n; k++)
			print_question(w, w->ports[i], false, &all.in[k]);
	}
	for (size_t i = 0; i < w->n_udp_ports; i++) {
		struct questions all = questions_for_udp(&pool, w->udp_ports[i]);

		for (size_t k = 0; k < all.n; k++)
			print_question(w, w->udp_ports[i], true, &all.in[k]);
	}
	if (few)
		printf("... and the other %zu ports with TCP only get a connection that waits for a greeting\n",
		       few);
	drop(&pool);
}
