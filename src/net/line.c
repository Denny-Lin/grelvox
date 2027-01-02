/* One connection: to open it, with TLS or without, to send and to read */
#include "net.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

volatile bool stop_all;

static SSL_CTX *tls, *anonymous_tls;
static pthread_mutex_t pace_lock = PTHREAD_MUTEX_INITIALIZER;
static double next_turn;

void rest(double seconds)
{
	double end = now() + seconds, left;

	while (!stop_all && (left = end - now()) > 0) {
		struct timespec time = { 0, left < 0.1 ? (long)(left * 1e9) : 100000000 };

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

static bool address(const char *ip, int port, struct sockaddr_storage *out, socklen_t *size)
{
	struct addrinfo hints = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV,
				  .ai_socktype = SOCK_STREAM },
			*found;
	char number[8];

	snprintf(number, sizeof(number), "%d", port);
	if (getaddrinfo(ip, number, &hints, &found))
		return false;
	memcpy(out, found->ai_addr, found->ai_addrlen);
	*size = found->ai_addrlen;
	freeaddrinfo(found);
	return true;
}

/* A connection that is not ready yet, or -1. None begins any more when the program has to stop. */
static int begin_now(const char *ip, int port, int kind)
{
	struct sockaddr_storage to;
	socklen_t size;
	int fd, on = 1;

	if (stop_all) {
		errno = ECANCELED;
		return -1;
	}
	if (!address(ip, port, &to, &size))
		return -1;
	fd = socket(to.ss_family, kind, 0);
	if (fd < 0)
		return -1;
	(void)on;
#ifdef SO_NOSIGPIPE
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
	if (fcntl(fd, F_SETFL, O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC) ||
	    (connect(fd, (struct sockaddr *)&to, size) && errno != EINPROGRESS)) {
		int error = errno;

		close(fd);
		errno = error;
		return -1;
	}
	return fd;
}

int begin(const char *ip, int port, int kind, const struct options *options)
{
	pace(options->rate);
	return begin_now(ip, port, kind);
}

int begin_patiently(const char *ip, int port, int kind, const struct options *options)
{
	int fd = begin(ip, port, kind, options);
	double end = now() + 30;

	while (fd < 0 && no_room(errno) && now() < end) {
		rest(0.2);
		fd = begin_now(ip, port, kind);
	}
	return fd;
}

bool ready(int fd, short events, double end)
{
	struct pollfd one = { fd, events, 0 };

	for (;;) {
		double left = end - now();
		/* looks now and then whether the user wants to stop */
		int n = poll(&one, 1, left > 0.2 ? 200 : left > 0 ? (int)(left * 1000) + 1 : 0);

		if (n > 0)
			return true;
		if (stop_all || (n < 0 && errno != EINTR) || now() >= end)
			return false;
	}
}

int finish_connect(int fd)
{
	int error = 0;
	socklen_t size = sizeof(error);

	return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) ? errno : error;
}

bool no_room(int error)
{
	return error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM;
}

int dial(const char *ip, int port, const struct options *options, int *error)
{
	int fd = begin_patiently(ip, port, SOCK_STREAM, options);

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

void hang_up(struct line *line)
{
	if (line->ssl)
		SSL_free(line->ssl);
	if (line->fd >= 0)
		close(line->fd);
	*line = (struct line){ -1, NULL };
}

static bool wait_for(struct line *line, int result, double end)
{
	int want = SSL_get_error(line->ssl, result);

	return (want == SSL_ERROR_WANT_READ || want == SSL_ERROR_WANT_WRITE) && now() < end &&
	       !stop_all && ready(line->fd, want == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, end);
}

/* The bytes of its certificate */
static struct bytes certificate_of(struct pool *pool, const SSL *ssl)
{
	X509 *certificate = SSL_get_peer_certificate(ssl);
	unsigned char *p = NULL;
	int size = certificate ? i2d_X509(certificate, &p) : 0;
	struct bytes out = size > 0 ? copy(pool, p, (size_t)size) : BYTES("");

	OPENSSL_free(p);
	X509_free(certificate);
	return out;
}

/* The bytes of its certificate, or a text that says why there is no TLS */
struct bytes start_tls(struct pool *pool, struct line *line, bool anonymous, bool *good)
{
	double end = now() + 5;
	int result;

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
	return certificate_of(pool, line->ssl);
}

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0 /* macOS has SO_NOSIGPIPE for it */
#endif

/* How many bytes went out, 0 if none yet, or less than 0 if no more can go out */
static ssize_t send_piece(struct line *line, struct bytes data, double end)
{
	ssize_t n;

	if (line->ssl) {
		ERR_clear_error();
		n = SSL_write(line->ssl, data.p, data.n > 16384 ? 16384 : (int)data.n);
		return n > 0 ? n : wait_for(line, (int)n, end) ? 0 : -1;
	}
	n = send(line->fd, data.p, data.n, MSG_NOSIGNAL);
	if (n < 0 && (errno == EINTR || (errno == EAGAIN && ready(line->fd, POLLOUT, end))))
		return 0;
	return n;
}

bool send_all(struct line *line, struct bytes data)
{
	double end = now() + 5;

	while (data.n) {
		ssize_t n = send_piece(line, data, end);

		if (n < 0)
			return false;
		data.p += n;
		data.n -= (size_t)n;
	}
	return true;
}

/* How many bytes came, 0 at the end or when the time is over, or less than 0 if it is worth another
 * try */
ssize_t read_piece(struct line *line, char *piece, size_t size, double end)
{
	ssize_t n;

	if (line->ssl) {
		ERR_clear_error();
		n = SSL_read(line->ssl, piece, (int)size);
		return n > 0 ? n : wait_for(line, (int)n, end) ? -1 : 0;
	}
	if (!ready(line->fd, POLLIN, end))
		return 0;
	n = recv(line->fd, piece, size, 0);
	return n >= 0 || errno == EAGAIN || errno == EINTR ? n : 0;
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
