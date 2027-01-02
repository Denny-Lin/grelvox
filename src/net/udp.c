/* Questions with UDP. Each has only one packet. On level 1, those without an answer count together
 * with the silent ports with TCP, whether the same port is open there or not: a firewall counts
 * them too. */
#include "net.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct sent {
	int fd, port;
	const char *name;
	struct text text;
	double end, last; /* the time limits: after the last piece, and for all */
};

struct visit {
	struct host *host;
	const struct options *options;
	struct sent *all, *open[AT_ONCE];
	size_t n, n_open, left_out;
};

static bool may_ask(const struct visit *r, int port, struct question *question)
{
	return question_for_udp(&r->host->pool, port, question) &&
	       (r->options->level > 1 || !is_careful(port, question->name));
}

static bool may_ask_more(const struct visit *r)
{
	if (r->options->level < 2)
		return r->n_open + r->host->silent + r->host->silent_udp < SILENT_LIMIT;
	return r->n_open < AT_ONCE;
}

static void send_question(struct visit *r, int port, const struct question *question)
{
	struct bytes data = question->steps[0].data;
	int fd = begin_patiently(r->host->ip, port, SOCK_DGRAM, r->options);
	struct sent *one;

	if (fd < 0 || send(fd, data.p, data.n, 0) < 0) {
		r->left_out++;
		if (fd >= 0)
			close(fd);
		return;
	}
	one = &r->all[r->n++];
	*one = (struct sent){ .fd = fd,
			      .port = port,
			      .name = question->name,
			      .text.pool = &r->host->pool,
			      .last = now() + 3 };
	one->end = one->last;
	r->open[r->n_open++] = one;
}

/* Takes what came. False: nobody is at this port, and the computer says so. */
static bool take_reply(struct visit *r, struct sent *one)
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
		return false;
	} else if (errno != EAGAIN && errno != EINTR) {
		one->end = 0;
	}
	return true;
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
		bool refused = polls[i].revents && !take_reply(r, one);

		if (!refused && now() < one->end)
			continue;
		close(one->fd);
		r->host->silent_udp += !refused && !one->text.n;
		r->open[i] = r->open[--r->n_open];
	}
}

static void keep_answers(struct visit *r)
{
	struct host *host = r->host;

	for (size_t i = 0; i < r->n; i++) {
		struct sent *one = &r->all[i];
		struct answer *answer = &host->answers[host->n];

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
size_t ask_udp(struct host *host, const int *ports, size_t n, const struct options *options)
{
	struct visit r = { .host = host,
			   .options = options,
			   .all = take(&host->pool, n * sizeof(*r.all)) };
	struct question question;
	size_t next = 0;

	while ((next < n || r.n_open) && !stop_all) {
		for (; next < n && !stop_all && may_ask_more(&r); next++)
			if (may_ask(&r, ports[next], &question))
				send_question(&r, ports[next], &question);
		if (!r.n_open)
			break;
		wait_for_answers(&r);
	}
	while (r.n_open)
		close(r.open[--r.n_open]->fd);
	for (; next < n; next++)
		r.left_out += may_ask(&r, ports[next], &question);
	keep_answers(&r);
	return r.left_out;
}
