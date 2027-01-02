/* Judges kept answers again */
#include "work.h"

#include <stdlib.h>
#include <string.h>

/* A file without the entries about the computers, for example from before: what answered was open.
 */
static void list_open(struct host *host)
{
	host->open = take(&host->pool, (host->n + 1) * sizeof(*host->open));
	for (size_t i = 0; i < host->n; i++) {
		bool again = host->answers[i].udp;

		for (size_t k = 0; k < host->n_open; k++)
			again = again || host->open[k] == host->answers[i].port;
		if (!again)
			host->open[host->n_open++] = host->answers[i].port;
	}
}

struct place {
	const struct answer *answer;
	size_t number;
};

static int by_computer(const void *a, const void *b)
{
	const struct place *x = a, *y = b;
	int order = strcmp(x->answer->ip, y->answer->ip);

	return order ? order : x->number < y->number ? -1 : 1;
}

static int by_number(const void *a, const void *b)
{
	const struct place *const *x = a, *const *y = b;

	return (*x)->number < (*y)->number ? -1 : 1;
}

static void recheck_one(struct work *w, const struct place *from, size_t n)
{
	struct host host = { .ip = from->answer->ip, .alive = true, .unsure = true };
	const struct json *about = NULL;

	host.answers = take(&host.pool, n * sizeof(*host.answers));
	for (size_t i = 0; i < n; i++) {
		const struct answer *answer = from[i].answer;

		if (answer->host) {
			about = answer->host;
			continue;
		}
		host.answers[host.n++] = *answer;
		if (answer->error && !host.unfinished)
			host.unfinished =
				words(&host.pool, "port %d %s", answer->port, answer->error);
	}
	if (about) {
		host.alive = host.n > 0;
		read_host(&host, about);
	} else {
		list_open(&host);
	}
	finish(w, &host,
	       host.n ? see(&host.pool, &w->data, host.answers, host.n) :
			(struct report){ .system = -1 });
	drop(&host.pool);
}

/* The computers come in the order of the file. */
void recheck(struct work *w, const struct answer *all, size_t n)
{
	struct pool pool = { 0 };
	struct place *places = take(&pool, (n + 1) * sizeof(*places));
	const struct place **first = take(&pool, (n + 1) * sizeof(*first));
	size_t n_first = 0;

	for (size_t i = 0; i < n; i++)
		places[i] = (struct place){ &all[i], i };
	qsort(places, n, sizeof(*places), by_computer);
	for (size_t i = 0; i < n; i++)
		if (!i || strcmp(places[i].answer->ip, places[i - 1].answer->ip))
			first[n_first++] = &places[i];
	qsort(first, n_first, sizeof(*first), by_number);
	for (size_t i = 0; i < n_first && !stop_all; i++) {
		size_t same = 1;

		while (first[i] + same < places + n &&
		       !strcmp(first[i][same].answer->ip, first[i]->answer->ip))
			same++;
		if (same > 10000) /* no computer has so many */
			die("too many answers of one computer in the file");
		recheck_one(w, first[i], same);
	}
	drop(&pool);
}
