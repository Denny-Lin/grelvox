/* What the files share that connect and ask
 *
 * The program does not hide: every question comes from the same address and says who asks. Where
 * somebody does not want to be asked, it stops: a firewall that drops everything gets few tries,
 * and a port that no longer answers gets no more. */
#ifndef NET_H
#define NET_H

#include "../grelvox.h"

#include <openssl/ssl.h>
#include <sys/types.h>

#define SILENT_LIMIT \
	14 /* on level 1: common guards block an address after 15 ports that the firewall drops */
#define AT_ONCE 64 /* on level 2 and above */
#define ANSWER_LIMIT 1000000
#define MANY 1000 /* open ports: no computer has so many, something answers for all of them */

/* ---- line.c: one connection ---- */

struct line {
	int fd;
	SSL *ssl;
};

void rest(double seconds);
bool no_room(int error); /* this computer has no room for one more connection */
bool ready(int fd, short events, double end); /* whether "events" came before the time "end" */
/* a connection that is not ready yet, or -1 */
int begin(const char *ip, int port, int kind, const struct options *options);
/* waits for room */
int begin_patiently(const char *ip, int port, int kind, const struct options *options);
int finish_connect(int fd); /* 0, or the error */
/* a connection that is ready, or -1 */
int dial(const char *ip, int port, const struct options *options, int *error);
void hang_up(struct line *line);
struct bytes start_tls(struct pool *pool, struct line *line, bool anonymous, bool *good);
bool send_all(struct line *line, struct bytes data);
ssize_t read_piece(struct line *line, char *piece, size_t size, double end);

/* ---- listen.c: one answer ---- */

struct heard {
	struct bytes text;
	bool half; /* the answer never became whole */
	bool flows; /* and the connection was still open */
};

bool is_half(struct pool *pool, struct bytes got, bool only_head, bool greets);
struct bytes before_break(struct bytes got, bool greets);
struct heard listen_to(struct pool *pool, struct line *line, bool only_head, bool greets);

/* ---- talk.c: one question ---- */

#define TOO_LONG "sends a page that is too long"

bool is_talk(const struct question *question);
const char *fault_of(int port, const struct question *question, size_t i, const struct heard *heard,
		     bool spoke);
const char *ask(struct pool *pool, const char *ip, int port, const struct question *question,
		int fd, const struct options *options, struct answer *out);

/* ---- find.c: which ports are open ---- */

struct open_port {
	/* fd: the connection that showed that it is open, for the first question, or -1 */
	int port, fd;
	double since; /* when that was */
	int after; /* this port of the same server comes first, or 0 */
	struct pool pool;
	struct answer *answers;
	size_t n;
};

size_t find_open_ports(struct host *host, const int *ports, size_t n, const struct options *options,
		       struct open_port *found);

/* ---- udp.c ---- */

size_t ask_udp(struct host *host, const int *ports, size_t n, const struct options *options);

#endif
