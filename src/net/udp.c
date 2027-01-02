/* Questions with UDP. Each has only one packet. On level 1, those without an answer count together
 * with the silent ports with TCP, whether the same port is open there or not: a firewall counts
 * them too. */
#include "net.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct wish {
	int port;
	struct question question;
};

struct sent {
	int fd, port;
	const char *name;
	struct text text;
	double end, last; /* the time limits: after the last piece, and for all */
	bool refused; /* nobody is at this port, and the computer says so */
	bool over; /* it was closed: an answer came, or a refusal, or its time was up */
};

struct visit {
	struct host *host;
	const struct options *options;
	struct sent *all, *open[AT_ONCE];
	size_t n, n_open, left_out, silent;
};

/* All questions for these ports */
static struct wish *make_wishes(struct visit *r, const int *ports, size_t n_ports, size_t *n)
{
	struct pool *pool = &r->host->pool;
	struct wish *out = NULL;

	*n = 0;
	for (size_t i = 0; i < n_ports; i++) {
		struct questions all = questions_for_udp(pool, ports[i]);

		for (size_t k = 0; k < all.n; k++) {
			if (r->options->level < 2 && is_careful(ports[i], all.in[k].name))
				continue;
			out = more(pool, out, *n * sizeof(*out), (*n + 1) * sizeof(*out));
			out[(*n)++] = (struct wish){ ports[i], all.in[k] };
		}
	}
	return out;
}

static bool may_ask_more(const struct visit *r)
{
	if (r->options->level < 2)
		return r->n_open + r->host->silent + r->silent < SILENT_LIMIT;
	return r->n_open < AT_ONCE;
}

static void send_question(struct visit *r, const struct wish *wish)
{
	struct bytes data = wish->question.steps[0].data;
	int fd = begin_patiently(r->host->ip, wish->port, SOCK_DGRAM, r->options);
	struct sent *one;

	if (fd < 0 || send(fd, data.p, data.n, 0) < 0) {
		r->left_out++;
		if (fd >= 0)
			close(fd);
		return;
	}
	one = &r->all[r->n++];
	*one = (struct sent){ .fd = fd,
			      .port = wish->port,
			      .name = wish->question.name,
			      .text.pool = &r->host->pool,
			      .last = now() + 3 };
	one->end = one->last;
	r->open[r->n_open++] = one;
}

/* Takes what came */
static void take_reply(struct visit *r, struct sent *one)
{
	char piece[8192];
	ssize_t n = recv(one->fd, piece, sizeof(piece), 0);

	if (n >= 0) {
		put(&one->text, piece, (size_t)n);
		one->end = one->text.n > ANSWER_LIMIT ? 0 :
			   now() + 0.7 < one->last    ? now() + 0.7 :
							one->last;
	} else if (errno == ECONNREFUSED) {
		r->host->alive = true;
		one->refused = true;
	} else if (errno != EAGAIN && errno != EINTR) {
		one->end = 0;
	}
}

/* Waits for the next answer or the end of a time limit */
static void wait_for_answers(struct visit *r)
{
	struct pollfd polls[AT_ONCE];
	double first = now() + 1;

	for (size_t i = 0; i < r->n_open; i++) {
		polls[i] = (struct pollfd){ r->open[i]->fd, POLLIN, 0 };
		first = r->open[i]->end < first ? r->open[i]->end : first;
	}
	first -= now();
	if (poll(polls, (nfds_t)r->n_open, first > 0 ? (int)(first * 1000) + 1 : 0) < 0)
		return;
	for (size_t i = r->n_open; i-- > 0;) {
		struct sent *one = r->open[i];

		if (polls[i].revents)
			take_reply(r, one);
		if (!one->refused && now() < one->end)
			continue;
		close(one->fd);
		one->over = true;
		r->silent += !one->refused && !one->text.n;
		r->open[i] = r->open[--r->n_open];
	}
}

/* Whether nothing came back from this port in the time that it had. Only its last question counts
 * for it. */
static bool is_silent(const struct visit *r, size_t last)
{
	for (size_t i = 0; i < r->n; i++)
		if (r->all[i].port == r->all[last].port &&
		    (i > last || !r->all[i].over || r->all[i].refused || r->all[i].text.n))
			return false;
	return true;
}

static void keep_answers(struct visit *r)
{
	struct host *host = r->host;

	host->answers = more(&host->pool, host->answers, host->n * sizeof(*host->answers),
			     (host->n + r->n) * sizeof(*host->answers));
	for (size_t i = 0; i < r->n; i++) {
		struct sent *one = &r->all[i];
		struct answer *answer = &host->answers[host->n];

		host->silent_udp += is_silent(r, i);
		if (!one->text.n)
			continue;
		host->alive = true;
		host->n++;
		*answer = (struct answer){ .ip = host->ip,
					   .port = one->port,
					   .udp = true,
					   .question = one->name,
					   .time = time(NULL),
					   .closed = -1,
					   .parts = take(&host->pool, sizeof(struct bytes)),
					   .n = 1 };
		answer->parts[0] = done(&one->text);
	}
}

/* Tells how many questions were left out */
size_t ask_udp(struct host *host, const int *ports, size_t n_ports, const struct options *options)
{
	struct visit r = { .host = host, .options = options };
	size_t n, next = 0;
	struct wish *wishes = make_wishes(&r, ports, n_ports, &n);

	r.all = take(&host->pool, n * sizeof(*r.all));
	while ((next < n || r.n_open) && !stop_all) {
		for (; next < n && !stop_all && may_ask_more(&r); next++)
			send_question(&r, &wishes[next]);
		if (!r.n_open)
			break;
		wait_for_answers(&r);
	}
	while (r.n_open)
		close(r.open[--r.n_open]->fd);
	keep_answers(&r);
	return r.left_out + n - next;
}
