/* Connects, asks and keeps the answers
 *
 * It does not hide: every question comes from the same address and says who asks. Where somebody does not want to be
 * asked, it stops: a firewall that drops everything gets few tries, and a port that no longer answers gets no more. */
#include "grelvox.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SILENT_LIMIT 14 /* on level 1: common guards block an address after 15 ports that the firewall drops */
#define AT_ONCE 64 /* on level 2 and above */
#define THREADS 24 /* ports of one computer that are asked at the same time */
#define ANSWER_LIMIT 1000000

volatile bool stop_all;

static SSL_CTX *tls, *anonymous_tls;

/* ---- pace ---- */

static pthread_mutex_t pace_lock = PTHREAD_MUTEX_INITIALIZER;
static double next_turn;

static void rest(double seconds)
{
	double end = now() + seconds, left;

	while (!stop_all && (left = end - now()) > 0) {
		struct timespec time = {0, left < 0.1 ? (long)(left * 1e9) : 100000000};

		nanosleep(&time, NULL);
	}
}

/* Waits until this connection has its turn */
static void pace(double rate)
{
	double turn, time;

	if (rate <= 0)
		return;
	pthread_mutex_lock(&pace_lock);
	time = now();
	turn = next_turn > time ? next_turn : time;
	next_turn = turn + 1 / rate;
	pthread_mutex_unlock(&pace_lock);
	if (turn > time)
		rest(turn - time);
}

/* ---- one connection ---- */

struct line {
	int fd;
	SSL *ssl;
};

static void hang_up(struct line *line)
{
	if (line->ssl)
		SSL_free(line->ssl);
	if (line->fd >= 0)
		close(line->fd);
	*line = (struct line){-1, NULL};
}

static bool address(const char *ip, int port, struct sockaddr_storage *out, socklen_t *size)
{
	struct addrinfo hints = {.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_socktype = SOCK_STREAM}, *found;
	char number[8];

	snprintf(number, sizeof(number), "%d", port);
	if (getaddrinfo(ip, number, &hints, &found))
		return false;
	memcpy(out, found->ai_addr, found->ai_addrlen);
	*size = found->ai_addrlen;
	freeaddrinfo(found);
	return true;
}

/* A connection that is not ready yet, or -1 */
static int begin(const char *ip, int port, int kind)
{
	struct sockaddr_storage to;
	socklen_t size;
	int fd, on = 1;

	if (!address(ip, port, &to, &size))
		return -1;
	fd = socket(to.ss_family, kind, 0);
	if (fd < 0)
		return -1;
	(void)on;
#ifdef SO_NOSIGPIPE
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
	if (fcntl(fd, F_SETFL, O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC) || (connect(fd, (struct sockaddr *)&to, size) && errno != EINPROGRESS)) {
		int error = errno;

		close(fd);
		errno = error;
		return -1;
	}
	return fd;
}

/* Whether "events" came before the time "end" */
static bool ready(int fd, short events, double end)
{
	struct pollfd one = {fd, events, 0};

	for (;;) {
		double left = end - now();
		int n = poll(&one, 1, left > 0 ? (int)(left * 1000) + 1 : 0);

		if (n > 0)
			return true;
		if (n == 0 || errno != EINTR || stop_all)
			return false;
	}
}

/* 0, or the error */
static int finish_connect(int fd)
{
	int error = 0;
	socklen_t size = sizeof(error);

	return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) ? errno : error;
}

static int dial(const char *ip, int port, const struct options *options, int *error)
{
	int fd;

	pace(options->rate);
	fd = begin(ip, port, SOCK_STREAM);
	if (fd < 0) {
		*error = errno;
		return -1;
	}
	*error = ready(fd, POLLOUT, now() + options->timeout) ? finish_connect(fd) : ETIMEDOUT;
	if (!*error)
		return fd;
	close(fd);
	return -1;
}

static bool wait_for(struct line *line, int result, double end)
{
	int want = SSL_get_error(line->ssl, result);

	return (want == SSL_ERROR_WANT_READ || want == SSL_ERROR_WANT_WRITE) && now() < end && ready(line->fd, want == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, end);
}

/* The bytes of its certificate, or a text that says why there is no TLS */
static struct bytes start_tls(struct pool *pool, struct line *line, bool anonymous, bool *good)
{
	double end = now() + 5;
	struct bytes out;
	unsigned char *p = NULL;
	X509 *certificate;
	int result, size;

	*good = false;
	ERR_clear_error();
	line->ssl = SSL_new(anonymous ? anonymous_tls : tls);
	if (!line->ssl || !SSL_set_fd(line->ssl, line->fd))
		return BYTES("no TLS: no memory");
	while ((result = SSL_connect(line->ssl)) != 1)
		if (!wait_for(line, result, end)) {
			const char *why = ERR_reason_error_string(ERR_peek_error());

			ERR_clear_error();
			return bytes(words(pool, "no TLS: %s", why ? why : "no answer"));
		}
	*good = true;
	certificate = SSL_get_peer_certificate(line->ssl);
	size = certificate ? i2d_X509(certificate, &p) : 0;
	out = size > 0 ? copy(pool, p, (size_t)size) : BYTES("");
	OPENSSL_free(p);
	X509_free(certificate);
	return out;
}

static bool send_all(struct line *line, struct bytes data)
{
	double end = now() + 5;

	while (data.n) {
		ssize_t n;

		if (line->ssl) {
			int size = data.n > 16384 ? 16384 : (int)data.n;

			ERR_clear_error();
			n = SSL_write(line->ssl, data.p, size);
			if (n <= 0 && !wait_for(line, (int)n, end))
				return false;
		} else {
#ifdef MSG_NOSIGNAL
			n = send(line->fd, data.p, data.n, MSG_NOSIGNAL);
#else
			n = send(line->fd, data.p, data.n, 0);
#endif
			if (n < 0 && errno != EINTR && (errno != EAGAIN || !ready(line->fd, POLLOUT, end)))
				return false;
		}
		if (n > 0) {
			data.p += n;
			data.n -= (size_t)n;
		}
	}
	return true;
}

/* What comes until the other side is quiet for a moment */
static struct bytes listen_to(struct pool *pool, struct line *line, double seconds)
{
	struct text out = {.pool = pool};
	double end = now() + seconds;
	char piece[8192];

	while (now() < end && out.n < ANSWER_LIMIT && !stop_all) {
		ssize_t n;
		double quiet;

		if (line->ssl) {
			ERR_clear_error();
			n = SSL_read(line->ssl, piece, sizeof(piece));
			if (n <= 0) {
				if (!wait_for(line, (int)n, end))
					break;
				continue;
			}
		} else {
			if (!ready(line->fd, POLLIN, end))
				break;
			n = recv(line->fd, piece, sizeof(piece), 0);
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0)
				break;
		}
		put(&out, piece, (size_t)n);
		quiet = now() + 0.7;
		end = quiet < end ? quiet : end;
	}
	return done(&out);
}

/* ---- one question ---- */

/* "fd" is a connection that is ready, or -1. False if the port does not answer any more. */
static bool ask(struct pool *pool, const char *ip, int port, const struct question *question, int fd, const struct options *options, struct answer *out)
{
	struct line line = {fd, NULL};
	int error = 0;
	bool good = true;

	*out = (struct answer){.ip = ip, .port = port, .question = question->name, .time = time(NULL), .parts = take(pool, (question->n + 1) * sizeof(*out->parts)), .has_closed = true};
	if (line.fd < 0)
		line.fd = dial(ip, port, options, &error);
	if (line.fd < 0) {
		out->error = words(pool, "%s", strerror(error));
		out->has_closed = false;
		return false;
	}
	for (size_t i = 0; i < question->n && !stop_all; i++) {
		const struct step *step = &question->steps[i];

		if (step->kind == AGAIN) {
			hang_up(&line);
			line.fd = dial(ip, port, options, &error);
			if (line.fd < 0) { /* the first answers still count */
				out->closed = -1;
				good = false;
				break;
			}
			continue;
		}
		if (step->kind == TLS || step->kind == ANONYMOUS_TLS) {
			bool started;

			out->parts[out->n++] = start_tls(pool, &line, step->kind == ANONYMOUS_TLS, &started);
			if (!started)
				break;
			continue;
		}
		if (step->kind != WAIT) {
			struct bytes data = step->kind == BUILD ? step->build(pool, ip, out->parts, out->n) : step->data;

			if (!data.p)
				break;
			if (!send_all(&line, data)) {
				if (!out->n)
					out->error = "the connection broke off";
				break;
			}
		}
		out->parts[out->n++] = listen_to(pool, &line, 6);
	}
	if (line.ssl)
		out->closed = -1; /* nobody looked */
	if (line.fd >= 0 && !line.ssl && !out->closed) {
		char one;

		out->closed = ready(line.fd, POLLIN, now() + 0.1) && !recv(line.fd, &one, 1, 0);
	}
	hang_up(&line);
	return good;
}

/* ---- one computer ---- */

struct door {
	int port, fd; /* fd: the connection that showed that it is open, for the first question */
	int after; /* this port of the same server comes first, or 0 */
};

struct round {
	struct host *host;
	const struct options *options;
	struct door *doors;
	size_t n, next, troubles;
	struct answer **answers; /* for each door */
	size_t *n_answers;
	struct pool *pools;
	const char *trouble;
	pthread_mutex_t lock;
};

static void ask_door(struct round *r, size_t d, const struct answer *before, size_t n_before)
{
	struct door *door = &r->doors[d];
	struct pool *pool = &r->pools[d];
	struct questions all = questions_for(pool, r->host->ip, door->port);
	struct answer *out = take(pool, (all.n + n_before) * sizeof(*out)); /* the answers of the other port stand first, for is_needed() */
	size_t n = n_before;

	if (n_before)
		memcpy(out, before, n_before * sizeof(*out));
	for (size_t i = 0; i < all.n && !stop_all; i++) {
		bool stop, good;

		if ((r->options->level < 2 && is_careful(door->port, all.in[i].name)) || !is_needed(door->port, all.in[i].name, out, n))
			continue;
		pthread_mutex_lock(&r->lock);
		stop = r->troubles > 1;
		pthread_mutex_unlock(&r->lock);
		if (stop)
			break;
		good = ask(pool, r->host->ip, door->port, &all.in[i], door->fd, r->options, &out[n]);
		door->fd = -1;
		n++;
		if (!good) {
			pthread_mutex_lock(&r->lock);
			r->troubles++;
			r->trouble = words(&r->host->pool, "port %d stopped answering", door->port);
			pthread_mutex_unlock(&r->lock);
			break;
		}
	}
	if (door->fd >= 0)
		close(door->fd);
	door->fd = -1;
	r->answers[d] = out + n_before;
	r->n_answers[d] = n - n_before;
}

static void *ask_doors(void *from)
{
	struct round *r = from;

	for (;;) {
		size_t d;

		pthread_mutex_lock(&r->lock);
		while (r->next < r->n && r->doors[r->next].after)
			r->next++;
		d = r->next++;
		pthread_mutex_unlock(&r->lock);
		if (d >= r->n)
			return NULL;
		ask_door(r, d, NULL, 0);
		for (size_t i = 0; i < r->n; i++)
			if (r->doors[i].after == r->doors[d].port)
				ask_door(r, i, r->answers[d], r->n_answers[d]);
	}
}

/* Which ports are open? Puts them into "doors" and tells how many were not tried. */
static size_t find_doors(struct host *host, const int *ports, size_t n, const struct options *options, struct door *doors, size_t *n_doors, size_t *silent)
{
	size_t limit = options->level < 2 ? SILENT_LIMIT : AT_ONCE, next = 0, open = 0;
	struct {
		int port;
		double end;
	} waits[AT_ONCE];
	struct pollfd polls[AT_ONCE];

	*silent = *n_doors = 0;
	while ((next < n || open) && !stop_all) {
		double first = now() + 1;

		while (next < n && open + (options->level < 2 ? *silent : 0) < limit) {
			int fd;

			pace(options->rate);
			fd = begin(host->ip, ports[next], SOCK_STREAM);
			if (fd < 0 && (errno == EMFILE || errno == ENFILE || errno == EAGAIN || errno == ENOBUFS)) {
				if (!open)
					rest(0.2);
				break; /* too many connections at the moment */
			}
			if (fd < 0) {
				if (errno == ECONNREFUSED)
					host->alive = true;
				else
					(*silent)++;
				next++;
				continue;
			}
			polls[open] = (struct pollfd){fd, POLLOUT, 0};
			waits[open].port = ports[next++];
			waits[open++].end = now() + options->timeout;
		}
		if (!open) {
			if (next < n && options->level < 2 && *silent >= limit)
				break;
			continue;
		}
		for (size_t i = 0; i < open; i++)
			first = waits[i].end < first ? waits[i].end : first;
		first -= now();
		if (poll(polls, (nfds_t)open, first > 0 ? (int)(first * 1000) + 1 : 0) < 0 && errno != EINTR)
			die("cannot wait for answers: %s", strerror(errno));
		for (size_t i = open; i-- > 0;) {
			int error;

			if (!polls[i].revents && now() < waits[i].end)
				continue;
			error = polls[i].revents ? finish_connect(polls[i].fd) : ETIMEDOUT;
			if (!error) {
				doors[(*n_doors)++] = (struct door){waits[i].port, polls[i].fd, 0};
				host->alive = true;
			} else {
				close(polls[i].fd);
				if (error == ECONNREFUSED || error == ECONNRESET)
					host->alive = true;
				else
					(*silent)++;
			}
			polls[i].revents = 0;
			open--;
			polls[i] = polls[open];
			waits[i] = waits[open];
		}
	}
	while (open)
		close(polls[--open].fd);
	return n - next;
}

/* Every question has only one packet, so all go out together. */
static void ask_udp(struct host *host, const int *ports, size_t n, size_t room, const struct round *r, const struct options *options)
{
	struct {
		int fd, port;
		const char *name;
		struct text text;
		double end;
	} *all = take(&host->pool, n * sizeof(*all));
	size_t sent = 0;
	double last = 0;

	for (size_t i = 0; i < n && !stop_all; i++) {
		struct question question;
		bool open = false;
		int fd;

		if (!question_for_udp(&host->pool, ports[i], &question) || (options->level < 2 && is_careful(ports[i], question.name)))
			continue;
		for (size_t d = 0; d < r->n; d++)
			open = open || r->doors[d].port == ports[i];
		if (!open && !room)
			continue;
		room -= !open;
		pace(options->rate);
		fd = begin(host->ip, ports[i], SOCK_DGRAM);
		if (fd < 0)
			continue;
		if (send(fd, question.steps[0].data.p, question.steps[0].data.n, 0) < 0) {
			close(fd);
			continue;
		}
		last = now() + 3;
		all[sent].fd = fd;
		all[sent].port = ports[i];
		all[sent].name = question.name;
		all[sent].text.pool = &host->pool;
		all[sent++].end = last;
	}
	for (bool waiting = sent > 0; waiting && !stop_all;) {
		struct pollfd polls[32];
		size_t which[32], k = 0;
		double first = last;

		for (size_t i = 0; i < sent && k < 32; i++)
			if (all[i].fd >= 0 && now() < all[i].end) {
				which[k] = i;
				polls[k++] = (struct pollfd){all[i].fd, POLLIN, 0};
				first = all[i].end < first ? all[i].end : first;
			}
		waiting = k > 0;
		if (!k)
			break;
		first -= now();
		if (poll(polls, (nfds_t)k, first > 0 ? (int)(first * 1000) + 1 : 0) < 0)
			continue;
		for (size_t i = 0; i < k; i++) {
			char piece[8192];
			ssize_t got;

			if (!polls[i].revents)
				continue;
			got = recv(polls[i].fd, piece, sizeof(piece), 0);
			if (got < 0) { /* nobody is there, and the computer says so */
				if (errno == ECONNREFUSED)
					host->alive = true;
				if (errno != EAGAIN && errno != EINTR)
					all[which[i]].end = 0;
				continue;
			}
			put(&all[which[i]].text, piece, (size_t)got);
			if (all[which[i]].text.n > ANSWER_LIMIT)
				all[which[i]].end = 0;
			else if (now() + 0.7 < all[which[i]].end)
				all[which[i]].end = now() + 0.7;
		}
	}
	for (size_t i = 0; i < sent; i++) {
		close(all[i].fd);
		if (!all[i].text.n)
			continue;
		host->alive = true;
		host->answers[host->n] = (struct answer){.ip = host->ip, .port = all[i].port, .udp = true, .question = all[i].name, .time = time(NULL), .closed = -1, .parts = take(&host->pool, sizeof(struct bytes)), .n = 1};
		host->answers[host->n++].parts[0] = done(&all[i].text);
	}
}

static int by_port(const void *a, const void *b)
{
	return ((const struct door *)a)->port - ((const struct door *)b)->port;
}

void look_at(struct host *host, const int *ports, size_t n, const int *udp_ports, size_t n_udp, const struct options *options)
{
	struct round r = {.host = host, .options = options};
	struct pool *pool = &host->pool;
	pthread_t threads[THREADS];
	size_t silent, left, total = 0, started = 0;
	struct text why = {.pool = pool};

	r.doors = take(pool, n * sizeof(*r.doors));
	left = find_doors(host, ports, n, options, r.doors, &r.n, &silent);
	qsort(r.doors, r.n, sizeof(*r.doors), by_port);
	for (size_t i = 0; i < r.n; i++)
		for (size_t k = 0; k < r.n; k++)
			if (same_server(r.doors[i].port) == r.doors[k].port)
				r.doors[i].after = r.doors[k].port;
	r.answers = take(pool, r.n * sizeof(*r.answers));
	r.n_answers = take(pool, r.n * sizeof(*r.n_answers));
	r.pools = take(pool, r.n * sizeof(*r.pools));
	pthread_mutex_init(&r.lock, NULL);
	for (; started < THREADS && started < r.n; started++) {
		pthread_attr_t small;
		int error;

		pthread_attr_init(&small);
		pthread_attr_setstacksize(&small, 512 * 1024);
		error = pthread_create(&threads[started], &small, ask_doors, &r);
		pthread_attr_destroy(&small);
		if (error)
			break;
	}
	if (r.n && !started)
		ask_doors(&r);
	while (started)
		pthread_join(threads[--started], NULL);
	pthread_mutex_destroy(&r.lock);
	for (size_t i = 0; i < r.n; i++)
		total += r.n_answers[i];
	host->answers = take(pool, (total + n_udp) * sizeof(*host->answers));
	for (size_t i = 0; i < r.n; i++) {
		if (r.n_answers[i])
			memcpy(host->answers + host->n, r.answers[i], r.n_answers[i] * sizeof(*host->answers));
		host->n += r.n_answers[i];
		hand_over(&r.pools[i], pool);
	}
	if (host->alive && r.troubles < 2)
		ask_udp(host, udp_ports, n_udp, options->level < 2 ? SILENT_LIMIT - (silent < SILENT_LIMIT ? silent : SILENT_LIMIT) : n_udp, &r, options);
	if (stop_all)
		put_words(&why, "stopped by the user");
	else if (host->alive && left)
		put_words(&why, words(pool, "a firewall drops the questions, so %zu of %zu ports were not tried", left, n));
	if (r.trouble)
		put_words(&why, words(pool, "%s%s", why.n ? "; " : "", r.troubles > 1 ? "several ports stopped answering, maybe it blocks this computer" : r.trouble));
	host->unfinished = why.n ? done(&why).p : NULL;
	host->looked = !stop_all;
}

void start_net(void)
{
	signal(SIGPIPE, SIG_IGN); /* OpenSSL writes without a flag against it */
	tls = SSL_CTX_new(TLS_client_method());
	anonymous_tls = SSL_CTX_new(TLS_client_method());
	if (!tls || !anonymous_tls)
		die("TLS does not start");
	/* The certificate is not checked: it is only read, and nothing secret is sent. */
	SSL_CTX_set_verify(tls, SSL_VERIFY_NONE, NULL);
	SSL_CTX_set_verify(anonymous_tls, SSL_VERIFY_NONE, NULL);
	SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION);
	/* NRPE encrypts without a certificate */
	SSL_CTX_set_max_proto_version(anonymous_tls, TLS1_2_VERSION);
	if (!SSL_CTX_set_cipher_list(anonymous_tls, "ADH:AECDH:ALL:@SECLEVEL=0"))
		die("TLS does not know the ciphers of NRPE");
}
