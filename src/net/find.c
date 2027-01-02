/* Which ports are open? */
#include "net.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define KEPT 32 /* open connections of one computer that wait for their first question */
#define DEAD                                                                                    \
	1000 /* silent ports of a computer that never answered, after which it is left alone on \
		every level */

struct search {
	struct host *host;
	const struct options *options;
	struct {
		int port;
		double end;
	} waits[AT_ONCE]; /* the connections that are not ready yet */
	struct pollfd polls[AT_ONCE]; /* the same ones */
	size_t n_waits;
	struct open_port *found;
	size_t n_found, n_kept;
	int ours; /* an error of this computer, so that the search ends, or 0 */
};

/* Errors of this computer: they say nothing about the other one. */
static bool is_ours(int error)
{
	return error == ENETUNREACH || error == ENETDOWN || error == EADDRNOTAVAIL ||
	       error == EACCES || error == EPERM || error == EAFNOSUPPORT || error == EINVAL;
}

static void note_error(struct search *s, int error)
{
	if (error == ECONNREFUSED)
		s->host->alive = true;
	else if (is_ours(error))
		s->ours = error;
	else
		s->host->silent++;
}

static bool may_try_more(const struct search *s)
{
	const struct host *host = s->host;
	size_t limit = s->options->level < 2 ? SILENT_LIMIT : AT_ONCE;

	if (s->options->level < 2 && s->n_waits + host->silent >= limit)
		return false;
	return s->n_waits < limit && (host->alive || s->n_waits + host->silent < DEAD);
}

/* Hangs up the connections that were kept for their first question */
static void let_go(struct search *s)
{
	for (size_t i = 0; i < s->n_found; i++)
		if (s->found[i].fd >= 0) {
			close(s->found[i].fd);
			s->found[i].fd = -1;
		}
	s->n_kept = 0;
}

/* Tries as many of the ports as it may at once, and tells how many */
static size_t try_ports(struct search *s, const int *ports, size_t n)
{
	size_t next = 0;

	while (next < n && may_try_more(s)) {
		int fd = begin(s->host->ip, ports[next], SOCK_STREAM, s->options);

		if (fd < 0 && stop_all)
			break;
		if (fd < 0 && no_room(errno)) {
			/* then the kept ones have to go, or nothing would ever move */
			if (!s->n_waits) {
				let_go(s);
				rest(0.2);
			}
			break;
		}
		if (fd >= 0) {
			s->polls[s->n_waits] = (struct pollfd){ fd, POLLOUT, 0 };
			s->waits[s->n_waits].port = ports[next];
			s->waits[s->n_waits++].end = now() + s->options->timeout;
		} else {
			note_error(s, errno);
			if (s->ours)
				break;
		}
		next++;
	}
	return next;
}

static void note_answer(struct search *s, size_t i)
{
	int fd = s->polls[i].fd, error = s->polls[i].revents ? finish_connect(fd) : ETIMEDOUT;
	/* with the second it was open, and hung up at once */
	bool is_open = !error || error == ECONNRESET;
	bool keep = !error && s->n_kept < KEPT;

	if (!keep)
		close(fd);
	if (!is_open) {
		note_error(s, error);
		return;
	}
	s->host->alive = true;
	s->n_kept += keep;
	s->found[s->n_found++] = (struct open_port){ .port = s->waits[i].port,
						     .fd = keep ? fd : -1,
						     .since = now() };
}

/* Waits for the next answer or the end of a time limit */
static void wait_for_answers(struct search *s)
{
	double first = now() + 1;

	for (size_t i = 0; i < s->n_waits; i++)
		first = s->waits[i].end < first ? s->waits[i].end : first;
	first -= now();
	if (poll(s->polls, (nfds_t)s->n_waits, first > 0 ? (int)(first * 1000) + 1 : 0) < 0 &&
	    errno != EINTR)
		die("cannot wait for answers: %s", strerror(errno));
	for (size_t i = s->n_waits; i-- > 0;) {
		if (!s->polls[i].revents && now() < s->waits[i].end)
			continue;
		note_answer(s, i);
		s->n_waits--;
		s->polls[i] = s->polls[s->n_waits];
		s->waits[i] = s->waits[s->n_waits];
	}
}

/* Puts the open ports into "found", and tells how many */
size_t find_open_ports(struct host *host, const int *ports, size_t n, const struct options *options,
		       struct open_port *found)
{
	struct search s = { .host = host, .options = options, .found = found };
	size_t next = 0;

	while ((next < n || s.n_waits) && !stop_all && !s.ours && s.n_found < MANY) {
		next += try_ports(&s, ports + next, n - next);
		if (s.n_waits)
			wait_for_answers(&s);
		else if (!may_try_more(&s))
			break;
	}
	host->untried = n - next + s.n_waits;
	while (s.n_waits)
		close(s.polls[--s.n_waits].fd);
	host->endless = s.n_found >= MANY && host->untried;
	if (s.ours)
		host->unfinished =
			words(&host->pool, "this computer cannot reach it: %s", strerror(s.ours));
	return s.n_found;
}
