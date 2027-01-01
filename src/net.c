/* Connects, asks and keeps the answers
 *
 * It does not hide: every question comes from the same address and says who asks. Where somebody does not want to be
 * asked, it stops: a firewall that drops everything gets few tries, and a port that no longer answers gets no more. */
#include "grelvox.h"

#include <arpa/inet.h>
#include <ctype.h>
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
#define PAGE_ENOUGH 65536 /* of a page, no more is looked at, but for a list of metrics */
#define HOST_LIMIT 30000000 /* bytes of all answers of one computer */
#define KEPT 32 /* open connections of one computer that wait for their first question */
#define FRESH 4 /* seconds: a connection that waited longer may be closed by the other side soon */
#define MANY 1000 /* open ports: no computer has so many, something answers for all of them */
#define DEAD 1000 /* silent ports of a computer that never answered, after which it is left alone on every level */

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
		int n = poll(&one, 1, left > 0.2 ? 200 : left > 0 ? (int)(left * 1000) + 1 : 0); /* looks now and then whether the user wants to stop */

		if (n > 0)
			return true;
		if (stop_all || (n < 0 && errno != EINTR) || now() >= end)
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

static bool no_room(int error)
{
	return error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM;
}

static int dial(const char *ip, int port, const struct options *options, int *error)
{
	int fd;

	pace(options->rate);
	for (double end = now() + 30; (fd = begin(ip, port, SOCK_STREAM)) < 0 && no_room(errno) && now() < end && !stop_all;)
		rest(0.2);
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

#define SPEAKS_IN_LINES "\\A(?:SSH-|\\d{3}[ -]|\\* |\\+OK|@RSYNCD|RFB |VERSION |INFO )"

/* Whether the last line of a server that speaks in lines has no end yet, where a version can go on, or whether it said
 * that more lines follow: "220-" and not "220 " */
static bool in_a_line(struct bytes got)
{
	if (has("\\ASSH-[^\\n]*\\n", got)) /* some, such as Dropbear, go on with bytes at once */
		return false;
	return has(SPEAKS_IN_LINES, got) && (got.p[got.n - 1] != '\n' || has("(?:\\A|\\n)\\d{3}-[^\\n]*\\n\\z|\\A(\\d{3})-(?!.*\\n\\1[ \\r\\n])", got));
}

/* MySQL and MariaDB greet with a packet that tells its length. */
static bool in_a_greeting(struct bytes got)
{
	const unsigned char *p = (const unsigned char *)got.p;

	return got.n > 2 && p[0] != 0xff && !p[2] && (got.n < 4 || !p[3]) && (got.n < 5 || p[4] == 10 || p[4] == 0xff) && got.n < (size_t)p[0] + ((size_t)p[1] << 8) + 4;
}

/* Whether a web answer is not whole yet. The answer to HEAD tells a length and has nothing behind the head. */
static bool in_a_page(struct pool *pool, struct bytes got, bool only_head)
{
	struct match match;

	if (!got.n || memcmp(got.p, "HTTP/", got.n < 5 ? got.n : 5))
		return false;
	if (!find("\\r?\\n\\r?\\n", got, 0, &match))
		return true;
	if (only_head || has("\\AHTTP/1\\.[01] (?:1\\d\\d|204|304)\\b", got)) /* without a body */
		return false;
	{
		struct bytes head = {got.p, match.from[0]}, body = {got.p + match.to[0], got.n - match.to[0]};

		if (find("(?i)\\nContent-Length: *(\\d{1,9})", head, 0, &match))
			return body.n < strtoul(group(pool, head, &match, 1), NULL, 10);
		return has("(?i)\\nTransfer-Encoding: *chunked", head) && !has("(?:\\A|\\n)0+[ \\t]*(?:;[^\\n]*)?\\r\\n", body);
	}
}

/* Takes away what may go on behind the break: half a version is a wrong version. */
static struct bytes before_break(struct bytes got, bool greets)
{
	struct match match;

	if (greets && in_a_greeting(got)) {
		got.n = 0;
	} else if (has(SPEAKS_IN_LINES, got) || !find("\\r?\\n\\r?\\n", got, 0, &match)) {
		while (got.n && got.p[got.n - 1] != '\n')
			got.n--;
	} else {
		while (got.n && (isalnum((unsigned char)got.p[got.n - 1]) || strchr(".+~:-_", got.p[got.n - 1])))
			got.n--;
	}
	got.p[got.n] = 0;
	return got;
}

static bool is_half(struct pool *pool, struct bytes got, bool only_head, bool greets)
{
	return in_a_line(got) || in_a_page(pool, got, only_head) || (greets && in_a_greeting(got));
}

/* What comes until the other side is quiet for a moment. Where an answer is clearly not whole, it waits longer.
 * "greets": nobody has asked anything yet. "half": the answer never became whole. "flows": the connection was still open. */
static struct bytes listen_to(struct pool *pool, struct line *line, double seconds, bool only_head, bool greets, bool *half, bool *flows)
{
	struct pool mine = {0}; /* an answer that grows leaves its smaller copies behind */
	struct text out = {.pool = &mine};
	struct bytes whole;
	double last = now() + seconds, end = last;
	char piece[8192];
	bool longer = false;

	*half = false;
	while (now() < end && out.n < ANSWER_LIMIT && !stop_all) {
		ssize_t n;
		struct bytes got;

		if (line->ssl) {
			ERR_clear_error();
			n = SSL_read(line->ssl, piece, sizeof(piece));
			if (n <= 0) {
				if (wait_for(line, (int)n, end))
					continue;
				break;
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
		got = (struct bytes){out.p, out.n};
		*half = is_half(pool, got, only_head, greets);
		if (greets && *half && !longer) { /* Postfix can let a visitor wait for 6 seconds after the first line, to see who cannot wait */
			longer = true;
			last += 4;
		}
		end = now() + 0.7;
		if (end > last || *half)
			end = last;
	}
	*flows = *half && now() >= last;
	whole = copy(pool, out.p, out.n);
	drop(&mine);
	return whole;
}

/* ---- one question ---- */

/* A service that is full or blocks us says so. */
static bool refuses(struct bytes answer)
{
	return has("(?i)\\AHTTP/1\\.[01] 403 .*(?:crowdsec|too many requests|(?:been|are|is) (?:temporarily )?(?:banned|blocked))", (struct bytes){answer.p, answer.n < 20000 ? answer.n : 20000}) || has("\\A(?:Not allowed at this time|Exceeded MaxStartups|421[ -]|HTTP/1\\.[01] 429 |-DENIED |-ERR max number of clients)|is blocked because of many connection errors|is not allowed to connect to this |(?i:too many (?:open )?connections|too many security failures|max connections \\(\\d+\\) reached)", (struct bytes){answer.p, answer.n < 300 ? answer.n : 300});
}

/* Programs at these ports say nothing to somebody who only connects: rpcbind, distcc, apcupsd and others. Printers listen at 9100. */
static bool may_be_silent(int port)
{
	static const int quiet[] = {111, 3050, 3260, 3551, 3632, 9100, 9102};
	bool usual = false;

	for (size_t i = 0; i < sizeof(quiet) / sizeof(*quiet); i++)
		if (quiet[i] == port)
			return true;
	for (size_t i = 0; i < n_usual_ports; i++)
		usual = usual || usual_ports[i] == port;
	return !usual; /* nobody knows what is there */
}

/* Whether the server greets and then answers each line */
static bool is_talk(const struct question *question)
{
	size_t i = 0;

	while (i < question->n && (question->steps[i].kind == TLS || question->steps[i].kind == ANONYMOUS_TLS))
		i++;
	return i < question->n && question->steps[i].kind == WAIT;
}

/* Whether every server of this kind answers the question, so that silence means that it no longer wants to */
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
	for (size_t i = question->steps[0].kind == TLS || question->steps[0].kind == ANONYMOUS_TLS; i < answer->n; i++)
		if (answer->parts[i].n && !has("\\Ano TLS: ", answer->parts[i]))
			return false;
	return true;
}

/* An IRC server can be silent while it looks for the name of the visitor, and nobody has to answer the last words. */
static bool may_end(int port, const struct question *question, size_t i)
{
	return !is_talk(question) || i + 1 >= question->n || port == 6667;
}

#define TOO_LONG "sends a page that is too long"

/* NULL, or what is wrong with the answer to step "i". "spoke": something came
 * before, on this connection or for a greeting on the one before. */
static const char *fault_of(int port, const struct question *question, size_t i, struct bytes got, bool half, bool flows, bool spoke)
{
	struct match match;

	if (refuses(got) || (question->steps[i].kind == WAIT && has("\\A(?:[45]\\d\\d[ -]|\\* BYE|-ERR)|\\n(?:421|554)[ -]", got)))
		return "turns us away";
	if (port == 6667 && i + 1 < question->n && has("(?:\\A|\\n)ERROR ", got))
		return "turns us away";
	if (stop_all)
		return NULL;
	if ((got.n >= ANSWER_LIMIT || (half && flows)) && got.n && starts_with(got.p, "HTTP/") && find("\\r?\\n\\r?\\n", got, 0, &match))
		return got.n > PAGE_ENOUGH && strcmp(question->name, "http /metrics") && (i + 1 == question->n || question->steps[i + 1].kind == AGAIN) ? NULL : TOO_LONG;
	if (got.n >= ANSWER_LIMIT)
		return "sends too much";
	if (half)
		return spoke && is_talk(question) && i + 1 == question->n ? NULL : "stopped in the middle of an answer";
	return !got.n && spoke && !may_end(port, question, i) ? "no longer answers" : NULL;
}

/* "fd" is a connection that is ready, or -1. NULL, or why the port gets no more questions. */
static const char *ask(struct pool *pool, const char *ip, int port, const struct question *question, int fd, const struct options *options, struct answer *out)
{
	struct line line = {fd, NULL};
	int error = 0;
	const char *trouble = NULL;
	bool spoke = false, ever = false;

	*out = (struct answer){.ip = ip, .port = port, .question = question->name, .time = time(NULL), .parts = take(pool, (question->n + 1) * sizeof(*out->parts)), .has_closed = true};
	if (line.fd < 0)
		line.fd = dial(ip, port, options, &error);
	if (line.fd < 0) {
		out->error = words(pool, "%s", strerror(error));
		out->has_closed = false;
		return "stopped answering";
	}
	for (size_t i = 0; i < question->n && !stop_all; i++) {
		const struct step *step = &question->steps[i];

		if (step->kind == AGAIN) {
			hang_up(&line);
			spoke = false;
			line.fd = dial(ip, port, options, &error);
			if (line.fd < 0) { /* the first answers still count */
				out->closed = -1;
				trouble = "stopped answering";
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
		bool only_head = false;

		if (step->kind != WAIT) {
			struct bytes data = step->kind == BUILD ? step->build(pool, ip, out->parts, out->n) : step->data;

			if (!data.p)
				break;
			only_head = data.n > 5 && !memcmp(data.p, "HEAD ", 5);
			if (!send_all(&line, data)) {
				if (!out->n)
					trouble = out->error = "broke the connection off";
				else if (!may_end(port, question, i))
					trouble = "no longer answers";
				break;
			}
		}
		bool half, flows, greets = step->kind == WAIT;
		struct bytes *got = &out->parts[out->n++];

		*got = listen_to(pool, &line, 6, only_head, greets, &half, &flows);
		trouble = fault_of(port, question, i, *got, half, flows, spoke || (greets && ever));
		spoke = spoke || got->n;
		ever = ever || got->n;
		if (half && !refuses(*got))
			*got = before_break(*got, greets);
		if (trouble || (half && !(i + 1 < question->n && question->steps[i + 1].kind == AGAIN)))
			break;
		if (greets && !got->n && port != 6667) /* IRC waits for the visitor */
			break; /* who speaks before the greeting looks like a sender of spam */
	}
	if (line.ssl)
		out->closed = -1; /* nobody looked */
	if (line.fd >= 0 && !line.ssl && !out->closed) {
		char one;

		out->closed = ready(line.fd, POLLIN, now() + 0.1) && !recv(line.fd, &one, 1, 0);
	}
	hang_up(&line);
	return trouble;
}

/* ---- one computer ---- */

struct door {
	int port, fd; /* fd: the connection that showed that it is open, for the first question, or -1 */
	double since;
	int after; /* this port of the same server comes first, or 0 */
};

struct round {
	struct host *host;
	const struct options *options;
	struct door *doors;
	size_t n, next, refusals; /* refusals: ports that stopped answering */
	struct answer **answers; /* for each door */
	size_t *n_answers;
	struct pool *pools;
	struct text troubles;
	size_t size; /* of all answers */
	pthread_mutex_t lock;
};

/* Whether the server still wants to talk */
static bool ask_door(struct round *r, size_t d, const struct answer *before, size_t n_before)
{
	struct door *door = &r->doors[d];
	struct pool *pool = &r->pools[d];
	struct questions all = questions_for(pool, r->host->ip, door->port);
	struct answer *out = take(pool, (all.n + n_before) * sizeof(*out)); /* the answers of the other port stand first, for is_needed() */
	size_t n = n_before;
	bool spoke = false, overloaded = false, willing = true, slow = false;

	if (n_before)
		memcpy(out, before, n_before * sizeof(*out));
	if (door->fd >= 0 && now() - door->since > FRESH) {
		close(door->fd);
		door->fd = -1;
	}
	for (size_t i = 0; i < all.n && !stop_all; i++) {
		const char *trouble;
		bool stop;

		if ((r->options->level < 2 && is_careful(door->port, all.in[i].name)) || !is_needed(door->port, all.in[i].name, out, n))
			continue;
		pthread_mutex_lock(&r->lock);
		stop = r->refusals > 1 || r->size > HOST_LIMIT;
		pthread_mutex_unlock(&r->lock);
		if (stop)
			break;
		trouble = ask(pool, r->host->ip, door->port, &all.in[i], door->fd, r->options, &out[n]);
		door->fd = -1;
		/* A server that starts again at this moment loses the first words of a visitor. */
		if (!trouble && n == n_before && !may_be_silent(door->port) && all.in[i].steps[0].kind == SEND && says_nothing(&all.in[i], &out[n]) && !stop_all)
			trouble = ask(pool, r->host->ip, door->port, &all.in[i], -1, r->options, &out[n]);
		n++;
		pthread_mutex_lock(&r->lock);
		for (size_t k = 0; k < out[n - 1].n; k++)
			r->size += out[n - 1].parts[k].n;
		pthread_mutex_unlock(&r->lock);
		if (!trouble && says_nothing(&all.in[i], &out[n - 1]) && !stop_all) {
			if (n == n_before + 1 && !may_be_silent(door->port))
				trouble = has("\\Ano TLS: ", out[n - 1].n ? out[n - 1].parts[0] : BYTES("")) ? "speaks no TLS with us" : out[n - 1].closed == 1 ? "hangs up at once" : all.in[i].steps[0].kind == TLS ? "says nothing behind TLS" : "says nothing";
			else if (spoke && needs_an_answer(&all.in[i]))
				trouble = "no longer answers";
		}
		if (!trouble && spoke && !overloaded && is_overloaded(&out[n - 1]))
			trouble = "answers 503: overloaded, out of order or a limit";
		overloaded = overloaded || is_overloaded(&out[n - 1]);
		spoke = spoke || !says_nothing(&all.in[i], &out[n - 1]);
		if (trouble && !strcmp(trouble, TOO_LONG)) { /* it does want to answer */
			if (slow)
				break; /* one that only takes time */
			slow = true;
		}
		if (trouble) {
			willing = (starts_with(trouble, "s") && strcmp(trouble, "stopped answering")) || starts_with(trouble, "hangs up"); /* says nothing, speaks no TLS, sends too much, stopped in the middle */
			pthread_mutex_lock(&r->lock);
			r->refusals += !willing;
			put_words(&r->troubles, r->troubles.n ? ", port " : "port ");
			put_words(&r->troubles, words(&r->host->pool, "%d %s", door->port, trouble));
			pthread_mutex_unlock(&r->lock);
			if (!strcmp(trouble, TOO_LONG))
				continue;
			break;
		}
	}
	if (door->fd >= 0)
		close(door->fd);
	door->fd = -1;
	r->answers[d] = out + n_before;
	r->n_answers[d] = n - n_before;
	return willing;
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
		if (ask_door(r, d, NULL, 0)) {
			for (size_t i = 0; i < r->n; i++)
				if (r->doors[i].after == r->doors[d].port)
					ask_door(r, i, r->answers[d], r->n_answers[d]);
			continue;
		}
		for (size_t i = 0; i < r->n; i++) /* the same server */
			if (r->doors[i].after == r->doors[d].port) {
				if (r->doors[i].fd >= 0)
					close(r->doors[i].fd);
				r->doors[i].fd = -1;
				pthread_mutex_lock(&r->lock);
				put_words(&r->troubles, words(&r->host->pool, ", so port %d was not asked", r->doors[i].port));
				pthread_mutex_unlock(&r->lock);
			}
	}
}

/* Errors of this computer: they say nothing about the other one. */
static bool is_ours(int error)
{
	return error == ENETUNREACH || error == ENETDOWN || error == EADDRNOTAVAIL || error == EACCES || error == EPERM || error == EAFNOSUPPORT || error == EINVAL;
}

/* Which ports are open? Puts them into "doors". */
static void find_doors(struct host *host, const int *ports, size_t n, const struct options *options, struct door *doors, size_t *n_doors)
{
	size_t limit = options->level < 2 ? SILENT_LIMIT : AT_ONCE, next = 0, open = 0, kept = 0, *silent = &host->silent;
	int ours = 0;
	struct {
		int port;
		double end;
	} waits[AT_ONCE];
	struct pollfd polls[AT_ONCE];

	while ((next < n || open) && !stop_all && !ours && *n_doors < MANY) {
		double first = now() + 1;

		while (next < n && open + (options->level < 2 ? *silent : 0) < limit && (host->alive || open + *silent < DEAD)) {
			int fd;

			pace(options->rate);
			fd = begin(host->ip, ports[next], SOCK_STREAM);
			if (fd < 0 && no_room(errno)) {
				if (!open) { /* then the waiting connections have to go, or nothing would ever move */
					for (size_t i = 0; i < *n_doors; i++)
						if (doors[i].fd >= 0) {
							close(doors[i].fd);
							doors[i].fd = -1;
						}
					kept = 0;
					rest(0.2);
				}
				break;
			}
			if (fd < 0) {
				if (is_ours(errno)) {
					ours = errno;
					break;
				}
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
			if (next < n && ((options->level < 2 && *silent >= limit) || (!host->alive && *silent >= DEAD)))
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
			if (error == ECONNRESET) { /* it was open, and hung up at once */
				close(polls[i].fd);
				doors[(*n_doors)++] = (struct door){.port = waits[i].port, .fd = -1};
				host->alive = true;
			} else if (!error) {
				if (kept < KEPT) {
					kept++;
				} else {
					close(polls[i].fd);
					polls[i].fd = -1;
				}
				doors[(*n_doors)++] = (struct door){.port = waits[i].port, .fd = polls[i].fd, .since = now()};
				host->alive = true;
			} else {
				close(polls[i].fd);
				if (error == ECONNREFUSED)
					host->alive = true;
				else if (is_ours(error))
					ours = error;
				else
					(*silent)++;
			}
			polls[i].revents = 0;
			open--;
			polls[i] = polls[open];
			waits[i] = waits[open];
		}
	}
	host->untried = n - next + open;
	while (open)
		close(polls[--open].fd);
	host->endless = *n_doors >= MANY && host->untried;
	if (ours)
		host->unfinished = words(&host->pool, "this computer cannot reach it: %s", strerror(ours));
}

/* Every question has only one packet. On level 1, questions without an answer count together with the silent ports with
 * TCP, whether the same port is open there or not: a firewall counts them too. Tells how many questions were left out. */
static size_t ask_udp(struct host *host, const int *ports, size_t n, const struct options *options)
{
	struct asked {
		int fd, port;
		const char *name;
		struct text text;
		double end, last; /* the time limits: after the last piece, and for all */
	} *all = take(&host->pool, n * sizeof(*all)), *open[AT_ONCE];
	size_t sent = 0, left = 0, n_open = 0, next = 0;

	while ((next < n || n_open) && !stop_all) {
		struct pollfd polls[AT_ONCE];
		double first = now() + 1;

		for (; next < n && !stop_all && n_open + (options->level < 2 ? host->silent + host->silent_udp : 0) < (options->level < 2 ? SILENT_LIMIT : AT_ONCE); next++) {
			struct question question;
			int fd;

			if (!question_for_udp(&host->pool, ports[next], &question) || (options->level < 2 && is_careful(ports[next], question.name)))
				continue;
			pace(options->rate);
			for (double end = now() + 30; (fd = begin(host->ip, ports[next], SOCK_DGRAM)) < 0 && no_room(errno) && now() < end && !stop_all;)
				rest(0.2);
			if (fd < 0 || send(fd, question.steps[0].data.p, question.steps[0].data.n, 0) < 0) {
				left++;
				if (fd >= 0)
					close(fd);
				continue;
			}
			all[sent] = (struct asked){.fd = fd, .port = ports[next], .name = question.name, .text.pool = &host->pool, .last = now() + 3};
			all[sent].end = all[sent].last;
			open[n_open++] = &all[sent++];
		}
		if (!n_open) {
			for (; next < n; next++) {
				struct question question;

				left += question_for_udp(&host->pool, ports[next], &question) && (options->level > 1 || !is_careful(ports[next], question.name));
			}
			break;
		}
		for (size_t i = 0; i < n_open; i++) {
			polls[i] = (struct pollfd){open[i]->fd, POLLIN, 0};
			first = open[i]->end < first ? open[i]->end : first;
		}
		first -= now();
		if (poll(polls, (nfds_t)n_open, first > 0 ? (int)(first * 1000) + 1 : 0) < 0)
			continue;
		for (size_t i = n_open; i-- > 0;) {
			struct asked *one = open[i];
			char piece[8192];
			bool refused = false;

			if (polls[i].revents) {
				ssize_t got = recv(one->fd, piece, sizeof(piece), 0);

				if (got >= 0) {
					put(&one->text, piece, (size_t)got);
					one->end = one->text.n > ANSWER_LIMIT ? 0 : now() + 0.7 < one->last ? now() + 0.7 : one->last;
				} else if (errno == ECONNREFUSED) { /* nobody is there, and the computer says so */
					refused = host->alive = true;
				} else if (errno != EAGAIN && errno != EINTR) {
					one->end = 0;
				}
			}
			if (!refused && now() < one->end)
				continue;
			close(one->fd);
			host->silent_udp += !refused && !one->text.n;
			n_open--;
			open[i] = open[n_open];
			polls[i] = polls[n_open];
		}
	}
	while (n_open)
		close(open[--n_open]->fd);
	for (size_t i = 0; i < sent; i++) {
		if (!all[i].text.n)
			continue;
		host->alive = true;
		host->answers[host->n] = (struct answer){.ip = host->ip, .port = all[i].port, .udp = true, .question = all[i].name, .time = time(NULL), .closed = -1, .parts = take(&host->pool, sizeof(struct bytes)), .n = 1};
		host->answers[host->n++].parts[0] = done(&all[i].text);
	}
	return left;
}

static int by_port(const void *a, const void *b)
{
	return ((const struct door *)a)->port - ((const struct door *)b)->port;
}

static void add_reason(struct text *why, const char *reason)
{
	if (why->n)
		put_words(why, "; ");
	put_words(why, reason);
}

void look_at(struct host *host, const int *ports, size_t n, const int *udp_ports, size_t n_udp, const struct options *options)
{
	struct pool *pool = &host->pool;
	struct round r = {.host = host, .options = options, .troubles = {.pool = pool}};
	pthread_t threads[THREADS];
	size_t total = 0, started = 0, left_udp = 0;
	struct text why = {.pool = pool};

	r.doors = take(pool, n * sizeof(*r.doors));
	find_doors(host, ports, n, options, r.doors, &r.n);
	qsort(r.doors, r.n, sizeof(*r.doors), by_port);
	host->open = take(pool, r.n * sizeof(*host->open));
	for (size_t i = 0; i < r.n; i++) {
		host->open[host->n_open++] = r.doors[i].port;
		for (size_t k = 0; same_server(r.doors[i].port) && k < r.n; k++)
			if (same_server(r.doors[i].port) == r.doors[k].port)
				r.doors[i].after = r.doors[k].port;
	}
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
	if (!host->unfinished && r.refusals < 2 && !stop_all)
		left_udp = ask_udp(host, udp_ports, n_udp, options);
	if (host->unfinished)
		put_words(&why, host->unfinished);
	else if (stop_all)
		put_words(&why, "stopped by the user");
	if (host->endless && !why.n)
		put_words(&why, words(pool, "it has more than %d open ports, so something before it answers for all of them, and %zu ports were not tried", MANY - 1, host->untried));
	else if (host->untried && !why.n)
		put_words(&why, words(pool, host->alive ? "a firewall drops the questions, so %zu of %zu ports were not tried" : "no answer at the first ports, so %zu of %zu were not tried", host->untried, n));
	if (!host->alive && host->single && !why.n)
		put_words(&why, "no answer");
	if (left_udp && host->alive && host->untried)
		put_words(&why, words(pool, ", nor %zu questions with UDP", left_udp));
	else if (left_udp && host->alive)
		add_reason(&why, words(pool, "a firewall drops the questions, so %zu questions with UDP were left out", left_udp));
	if (r.troubles.n)
		add_reason(&why, done(&r.troubles).p);
	if (r.size > HOST_LIMIT)
		add_reason(&why, "it sends too much, so nothing more was asked");
	if (r.refusals > 1)
		add_reason(&why, "so nothing more was asked");
	host->unfinished = why.n ? done(&why).p : NULL;
}

void start_net(void)
{
	tls = SSL_CTX_new(TLS_client_method());
	anonymous_tls = SSL_CTX_new(TLS_client_method());
	if (!tls || !anonymous_tls)
		die("TLS does not start");
	/* The certificate is not checked: it is only read, and nothing secret is sent. */
	SSL_CTX_clear_mode(tls, SSL_MODE_AUTO_RETRY); /* or one call could go on for ever */
	SSL_CTX_clear_mode(anonymous_tls, SSL_MODE_AUTO_RETRY);
	SSL_CTX_set_verify(tls, SSL_VERIFY_NONE, NULL);
	SSL_CTX_set_verify(anonymous_tls, SSL_VERIFY_NONE, NULL);
	SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION);
	/* NRPE encrypts without a certificate */
	SSL_CTX_set_max_proto_version(anonymous_tls, TLS1_2_VERSION);
	if (!SSL_CTX_set_cipher_list(anonymous_tls, "ADH:AECDH:ALL:@SECLEVEL=0"))
		die("TLS does not know the ciphers of NRPE");
}
