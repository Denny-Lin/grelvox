/* Looks at all computers, several at the same time */
#include "work.h"

#include <errno.h>
#include <signal.h>
#include <sys/resource.h>

#define WORKERS 32 /* computers at the same time */

/* After each computer everything is on the disk, also if the program ends before the last one. */
static void flush(struct work *w, FILE *file)
{
	if (fflush(file) && !w->failed)
		w->failed = errno;
}

/* Keeps the raw answers */
static void save_answers(struct work *w, const struct host *host)
{
	for (size_t i = 0; i < host->n; i++) {
		write_answer(w->saved, &host->answers[i], !w->first_saved);
		w->first_saved = true;
	}
	write_host(w->saved, host, !w->first_saved);
	w->first_saved = true;
	flush(w, w->saved);
}

/* Writes down what was found at one computer */
void finish(struct work *w, struct host *host, struct report report)
{
	struct result result = { host, report };

	pthread_mutex_lock(&w->lock);
	w->finished++;
	count_result(&result, &w->totals);
	if (w->progress)
		fputs("\r\033[K", stderr);
	if (w->table) {
		print_result(w->table, &result, w->color, w->verbose);
		flush(w, w->table);
	}
	if (w->json) {
		write_json_result(w->json, w->json_hosts, &result, &w->findings, w->written++,
				  w->data.knows_attacks);
		flush(w, w->json);
		flush(w, w->json_hosts);
	}
	if (w->saved)
		save_answers(w, host);
	if (w->failed)
		stop_all = true; /* nobody would see the rest */
	if (w->progress && w->finished < w->targets.n)
		fprintf(stderr, "%zu of %zu computers done", w->finished, w->targets.n);
	pthread_mutex_unlock(&w->lock);
}

static void look_at_target(struct work *w, const struct target *target)
{
	struct host host = { .ip = target->ip,
			     .name = target->name,
			     .single = target->single,
			     .level = w->options.level };
	struct report report = { .system = -1 };

	if (target->problem)
		host.unfinished = target->problem;
	else if (stop_all)
		host.unfinished = "the program was stopped";
	else
		look_at(&host, w->ports, w->n_ports, w->udp_ports, w->n_udp_ports, &w->options);
	if (host.n)
		report = see(&host.pool, &w->data, host.answers, host.n);
	finish(w, &host, report);
	drop(&host.pool);
}

static void *work_on(void *from)
{
	struct work *w = from;

	for (;;) {
		size_t i;

		pthread_mutex_lock(&w->lock);
		i = w->next++;
		pthread_mutex_unlock(&w->lock);
		if (i >= w->targets.n)
			return NULL;
		look_at_target(w, &w->targets.in[i]);
	}
}

static void on_signal(int number)
{
	stop_all = true;
	signal(number, SIG_DFL); /* a second one ends at once */
}

void scan(struct work *w)
{
	pthread_t threads[WORKERS];
	struct rlimit files;
	size_t n = 0;

	if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < 8192) {
		files.rlim_cur = files.rlim_max < 8192 ? files.rlim_max : 8192;
		setrlimit(RLIMIT_NOFILE, &files); /* where this is not allowed, connections wait */
	}
	start_net();
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	for (; n < WORKERS && n < w->targets.n; n++)
		if (pthread_create(&threads[n], NULL, work_on, w))
			break;
	if (!n)
		work_on(w);
	while (n)
		pthread_join(threads[--n], NULL);
}
