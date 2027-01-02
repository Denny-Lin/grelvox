/* One computer: finds its open ports, asks them at the same time, and says what is unfinished */
#include "net.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define THREADS 24 /* ports of one computer that are asked at the same time */
#define HOST_LIMIT 30000000 /* bytes of all answers of one computer */
/* Seconds: a connection that waited longer may be closed by the other side soon */
#define FRESH 4

struct round {
	struct host *host;
	const struct options *options;
	struct open_port *ports;
	size_t n, next;
	size_t refusals; /* ports that stopped answering */
	size_t size; /* of all answers */
	struct text troubles;
	pthread_mutex_t lock;
};

/* How a port took the questions so far */
struct mood {
	bool spoke, overloaded, slow;
};

/* ---- the questions of one port ---- */

/* Programs at these ports say nothing to somebody who only connects: rpcbind, distcc, apcupsd and
 * others. Printers listen at 9100. */
static bool may_be_silent(int port)
{
	static const int quiet[] = { 111, 3050, 3260, 3551, 3632, 9100, 9102 };
	bool usual = false;

	for (size_t i = 0; i < sizeof(quiet) / sizeof(*quiet); i++)
		if (quiet[i] == port)
			return true;
	for (size_t i = 0; i < n_usual_ports; i++)
		usual = usual || usual_ports[i] == port;
	return !usual; /* nobody knows what is there */
}

/* Whether every server of this kind answers the question, so that silence means that it no longer
 * wants to */
static bool needs_an_answer(const struct question *question)
{
	return is_talk(question) || starts_with(question->name, "http ");
}

/* A web server that answered before and is now overloaded, or says so because of a limit */
static bool is_overloaded(const struct answer *answer)
{
	for (size_t i = 0; i < answer->n; i++)
		if (has("\\AHTTP/1\\.[01] 503 ", answer->parts[i]))
			return true;
	return false;
}

/* The certificate comes first and is no answer. */
static bool says_nothing(const struct question *question, const struct answer *answer)
{
	for (size_t i = question->steps[0].kind == TLS || question->steps[0].kind == ANONYMOUS_TLS;
	     i < answer->n; i++)
		if (answer->parts[i].n && !has("\\Ano TLS: ", answer->parts[i]))
			return false;
	return true;
}

static const char *why_silent(const struct question *question, const struct answer *answer)
{
	if (answer->n && has("\\Ano TLS: ", answer->parts[0]))
		return "speaks no TLS with us";
	if (answer->closed == 1)
		return "hangs up at once";
	return question->steps[0].kind == TLS ? "says nothing behind TLS" : "says nothing";
}

/* NULL, or what an answer tells about a server that no longer wants to talk, or never did */
static const char *trouble_in(int port, const struct question *question,
			      const struct answer *answer, bool is_first, const struct mood *mood)
{
	if (says_nothing(question, answer) && !stop_all) {
		if (is_first && !may_be_silent(port))
			return why_silent(question, answer);
		if (mood->spoke && needs_an_answer(question))
			return "no longer answers";
	}
	return mood->spoke && !mood->overloaded && is_overloaded(answer) ?
		       "answers 503: overloaded, out of order or a limit" :
		       NULL;
}

/* A server that starts again at this moment loses the first words of a visitor, so the first
 * question may go out twice. */
static const char *ask_patiently(struct round *r, struct open_port *port,
				 const struct question *question, bool is_first, struct answer *out)
{
	const char *trouble =
		ask(&port->pool, r->host->ip, port->port, question, port->fd, r->options, out);

	port->fd = -1;
	if (trouble || stop_all || !is_first || may_be_silent(port->port) ||
	    question->steps[0].kind != SEND || !says_nothing(question, out))
		return trouble;
	return ask(&port->pool, r->host->ip, port->port, question, -1, r->options, out);
}

static bool is_enough(struct round *r)
{
	bool enough;

	pthread_mutex_lock(&r->lock);
	enough = r->refusals > 1 || r->size > HOST_LIMIT;
	pthread_mutex_unlock(&r->lock);
	return enough;
}

static void add_size(struct round *r, const struct answer *answer)
{
	pthread_mutex_lock(&r->lock);
	for (size_t i = 0; i < answer->n; i++)
		r->size += answer->parts[i].n;
	pthread_mutex_unlock(&r->lock);
}

/* Whether the server may still want to talk: it says nothing, speaks no TLS, sends too much,
 * stopped in the middle or hangs up. All others turn us away. */
static bool note_trouble(struct round *r, int port, const char *trouble)
{
	bool willing = (starts_with(trouble, "s") && strcmp(trouble, "stopped answering")) ||
		       starts_with(trouble, "hangs up");

	pthread_mutex_lock(&r->lock);
	r->refusals += !willing;
	put_words(&r->troubles, r->troubles.n ? ", port " : "port ");
	put_words(&r->troubles, words(&r->host->pool, "%d %s", port, trouble));
	pthread_mutex_unlock(&r->lock);
	return willing;
}

static void let_go(struct open_port *port)
{
	if (port->fd >= 0)
		close(port->fd);
	port->fd = -1;
}

/* Whether the server still wants to talk. "before": another port of the same server, whose answers
 * tell what is worth asking here, or NULL */
static bool ask_port(struct round *r, struct open_port *port, const struct open_port *before)
{
	struct questions all = questions_for(&port->pool, r->host->ip, port->port);
	size_t n_before = before ? before->n : 0, n = n_before;
	struct answer *out = take(&port->pool, (all.n + n_before) * sizeof(*out));
	struct mood mood = { .spoke = false };
	bool willing = true;

	if (n_before)
		memcpy(out, before->answers, n_before * sizeof(*out));
	if (now() - port->since > FRESH)
		let_go(port);
	for (size_t i = 0; i < all.n && !stop_all; i++) {
		const struct question *question = &all.in[i];
		struct answer *answer = &out[n];
		bool is_first = n == n_before, too_long;
		const char *trouble;

		if ((r->options->level < 2 && is_careful(port->port, question->name)) ||
		    !is_needed(port->port, question->name, out, n))
			continue;
		if (is_enough(r))
			break;
		trouble = ask_patiently(r, port, question, is_first, answer);
		if (stop_all && !answer->n)
			break;
		n++;
		add_size(r, answer);
		if (!trouble)
			trouble = trouble_in(port->port, question, answer, is_first, &mood);
		mood.overloaded = mood.overloaded || is_overloaded(answer);
		mood.spoke = mood.spoke || !says_nothing(question, answer);
		if (!trouble || stop_all)
			continue;
		/* it does want to answer, but a second page would only take time */
		too_long = !strcmp(trouble, TOO_LONG);
		if (too_long && mood.slow)
			break;
		willing = note_trouble(r, port->port, trouble);
		if (!too_long)
			break;
		mood.slow = true;
	}
	let_go(port);
	port->answers = out + n_before;
	port->n = n - n_before;
	return willing;
}

/* ---- all ports of one computer ---- */

static struct open_port *next_port(struct round *r)
{
	size_t i;

	pthread_mutex_lock(&r->lock);
	while (r->next < r->n && r->ports[r->next].after)
		r->next++;
	i = r->next++;
	pthread_mutex_unlock(&r->lock);
	return i < r->n ? &r->ports[i] : NULL;
}

static void leave_out(struct round *r, struct open_port *port)
{
	let_go(port);
	pthread_mutex_lock(&r->lock);
	put_words(&r->troubles, words(&r->host->pool, ", so port %d was not asked", port->port));
	pthread_mutex_unlock(&r->lock);
}

static void *ask_ports(void *from)
{
	struct round *r = from;
	struct open_port *port;

	while ((port = next_port(r))) {
		bool willing = ask_port(r, port, NULL);

		for (size_t i = 0; i < r->n; i++) { /* the other ports of the same server */
			if (r->ports[i].after != port->port)
				continue;
			if (willing)
				ask_port(r, &r->ports[i], port);
			else
				leave_out(r, &r->ports[i]);
		}
	}
	return NULL;
}

static void ask_at_the_same_time(struct round *r)
{
	pthread_t threads[THREADS];
	pthread_attr_t small;
	size_t n = 0;

	pthread_mutex_init(&r->lock, NULL);
	pthread_attr_init(&small);
	pthread_attr_setstacksize(&small, 512 * 1024);
	while (n < THREADS && n < r->n && !pthread_create(&threads[n], &small, ask_ports, r))
		n++;
	pthread_attr_destroy(&small);
	if (!n)
		ask_ports(r);
	while (n)
		pthread_join(threads[--n], NULL);
	pthread_mutex_destroy(&r->lock);
}

static int by_port(const void *a, const void *b)
{
	return ((const struct open_port *)a)->port - ((const struct open_port *)b)->port;
}

static void find_ports(struct round *r, const int *ports, size_t n)
{
	struct host *host = r->host;

	r->ports = take(&host->pool, n * sizeof(*r->ports));
	r->n = find_open_ports(host, ports, n, r->options, r->ports);
	qsort(r->ports, r->n, sizeof(*r->ports), by_port);
	host->open = take(&host->pool, r->n * sizeof(*host->open));
	for (size_t i = 0; i < r->n; i++) {
		int first = same_server(r->ports[i].port);

		host->open[host->n_open++] = r->ports[i].port;
		for (size_t k = 0; first && k < r->n; k++)
			if (r->ports[k].port == first)
				r->ports[i].after = first;
	}
}

/* Leaves room for the answers with UDP */
static void collect_answers(struct round *r, size_t n_udp)
{
	struct host *host = r->host;
	size_t total = n_udp;

	for (size_t i = 0; i < r->n; i++)
		total += r->ports[i].n;
	host->answers = take(&host->pool, total * sizeof(*host->answers));
	for (size_t i = 0; i < r->n; i++) {
		struct open_port *port = &r->ports[i];

		if (port->n)
			memcpy(host->answers + host->n, port->answers,
			       port->n * sizeof(*host->answers));
		host->n += port->n;
		hand_over(&port->pool, &host->pool);
	}
}

static void add_reason(struct text *why, const char *reason)
{
	if (why->n)
		put_words(why, "; ");
	put_words(why, reason);
}

/* Why ports were not tried, or NULL */
static const char *why_untried(struct host *host, size_t n)
{
	if (host->unfinished)
		return host->unfinished;
	if (stop_all)
		return "the program was stopped";
	if (host->endless)
		return words(
			&host->pool,
			"it has more than %d open ports, so something before it answers for all of them, and %zu ports were not tried",
			MANY - 1, host->untried);
	if (host->untried)
		return words(
			&host->pool,
			host->alive ?
				"a firewall drops the questions, so %zu of %zu ports were not tried" :
				"no answer at the first ports, so %zu of %zu were not tried",
			host->untried, n);
	return !host->alive && host->single ? "no answer" : NULL;
}

/* NULL, or all that stayed unfinished. "n": the ports that were wanted */
static const char *why_unfinished(struct round *r, size_t n, size_t left_udp)
{
	struct host *host = r->host;
	struct text why = { .pool = &host->pool };
	const char *untried = why_untried(host, n);

	if (untried)
		put_words(&why, untried);
	if (left_udp && stop_all)
		add_reason(&why, words(&host->pool, "questions with UDP that were left out: %zu",
				       left_udp));
	else if (left_udp && host->alive && host->untried)
		put_words(&why, words(&host->pool, ", nor %zu questions with UDP", left_udp));
	else if (left_udp && host->alive)
		add_reason(
			&why,
			words(&host->pool,
			      "a firewall drops the questions, so %zu questions with UDP were left out",
			      left_udp));
	if (r->troubles.n)
		add_reason(&why, done(&r->troubles).p);
	if (r->size > HOST_LIMIT)
		add_reason(&why, "it sends too much, so nothing more was asked");
	if (r->refusals > 1)
		add_reason(&why, "so nothing more was asked");
	return why.n ? done(&why).p : NULL;
}

void look_at(struct host *host, const int *ports, size_t n, const int *udp_ports, size_t n_udp,
	     const struct options *options)
{
	struct round r = { .host = host, .options = options, .troubles = { .pool = &host->pool } };
	size_t left_udp = 0;

	find_ports(&r, ports, n);
	ask_at_the_same_time(&r);
	collect_answers(&r, n_udp);
	if (!host->unfinished && r.refusals < 2 && !stop_all)
		left_udp = ask_udp(host, udp_ports, n_udp, options);
	host->unfinished = why_unfinished(&r, n, left_udp);
}
