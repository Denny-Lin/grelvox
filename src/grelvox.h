/* grelvox - sees from the network which security updates are missing
 * Copyright (C) 2027 Hungyu Lin. License: GPL-3.0, see LICENSE. */
#ifndef GRELVOX_H
#define GRELVOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define VERSION "0.1"

/* ---- util.c: memory, bytes, patterns ---- */

/* Memory that is given back all at once. Each computer has its own. */
struct pool {
	struct block *last;
};

void *take(struct pool *pool, size_t size); /* filled with zeros */
void *more(struct pool *pool, void *old, size_t had, size_t wanted);
void drop(struct pool *pool);
void hand_over(struct pool *from, struct pool *to); /* "to" then has the memory of both */

struct bytes {
	char *p; /* always with a zero behind the last byte */
	size_t n;
};

/* Bytes that grow */
struct text {
	struct pool *pool;
	char *p;
	size_t n, room;
};

#define BYTES(literal) ((struct bytes){ (char *)(literal), sizeof(literal) - 1 })
struct bytes bytes(const char *words);
struct bytes copy(struct pool *pool, const void *from, size_t n);
char *words(struct pool *pool, const char *format, ...) __attribute__((format(printf, 2, 3)));
void put(struct text *text, const void *from, size_t n);
void put_words(struct text *text, const char *from);
/* big: the highest byte first */
void put_number(struct text *text, uint64_t number, int size, bool big);
struct bytes done(struct text *text);
struct bytes unbase64(struct pool *pool, const char *from, size_t n);
struct bytes base64(struct pool *pool, struct bytes from);

#define GROUPS 12
struct match {
	size_t from[GROUPS], to[GROUPS];
	bool has[GROUPS];
};

/* Looks for a pattern from a place on. Dots also match line ends. "pattern" must stay in memory. */
bool find(const char *pattern, struct bytes in, size_t at, struct match *match);
bool has(const char *pattern, struct bytes in);
char *group(struct pool *pool, struct bytes in, const struct match *match, int number);

extern const char *remove_if_dying; /* a file that is not ready yet */
void clean(char *words); /* takes out signs that change the screen */
/* the length of a whole letter of UTF-8, or 0 and the byte */
size_t letter(const char *from, unsigned *code);
void die(const char *format, ...) __attribute__((format(printf, 1, 2), noreturn));
bool starts_with(const char *words, const char *begin);
double now(void); /* seconds of a clock that nobody can set */

/* ---- json.c ---- */

enum kind { NOTHING, BOOLEAN, NUMBER, WORDS, LIST, OBJECT };

struct json {
	enum kind kind;
	double number; /* also 0 and 1 for false and true */
	struct bytes words;
	size_t n;
	struct bytes *names; /* only for objects */
	struct json *in;
};

/* NULL if it is not valid. "why" then says where. */
struct json *read_json(struct pool *pool, struct bytes from, const char **why);
struct json *at(const struct json *object, const char *name); /* NULL if there is none */
const char *words_at(const struct json *object, const char *name);
void write_words(FILE *to, const char *words); /* with quotes */

/* ---- data/: what the distributions have repaired ---- */

/* One for each file in the list */
#define SYSTEM(...) +1
enum {
	SYSTEMS = 0
#include "systems/list.h"
};
#undef SYSTEM

struct fix {
	const char *cve, *version;
	const char *pro; /* the version that only Ubuntu Pro gets, or NULL */
	int severity; /* 0 is the worst, see severity_word, or UNRATED, or NO_RATINGS */
	double cvss; /* base score of CVSS 3, or -1 */
	/* the severity is the word of Ubuntu; somebody uses it in attacks */
	bool by_ubuntu, exploited;
};

/* the last one: older data does not say it for any CVE */
enum { SEVERITIES = 5, UNRATED = SEVERITIES, NO_RATINGS };
extern const char *const severity_word[SEVERITIES];

struct day {
	const char *version;
	int64_t time;
};

/* A package and the short forms of its version that servers show: see plain() and upstream() */
struct version {
	const char *name, *plain, *upstream;
};

/* One source package in one release */
struct source {
	const char *name;
	int system;
	struct fix *fixes;
	struct version *versions, *past; /* named by the patch data; named by the changelog */
	/* "secure" has time 0 if it never came as a security update */
	struct day *made, *times, *secure, *dates;
	struct day *built; /* the version here is the build number, and "builds" has the package */
	const char **builds;
	size_t n_fixes, n_versions, n_past, n_made, n_times, n_secure, n_dates, n_built;
};

struct line_of_postgres {
	const char *main, *line;
	const char **versions;
	size_t n;
};

struct data {
	struct pool pool;
	struct source *sources[SYSTEMS];
	size_t n_sources[SYSTEMS];
	struct line_of_postgres *lines;
	size_t n_lines;
	const char *date; /* of the newest entry, or NULL */
	bool knows_attacks; /* whether it has the list of CVEs that are used in attacks */
};

int64_t time_of(const struct json *number);
bool read_day(const char *from, struct tm *to); /* 2027-01-31 */
void load_data(struct data *data, const char *path);
void warn_if_less(const struct data *data);
struct source *source_of(const struct data *data, int system, const char *name);
const char *plain(struct pool *pool, const char *version);
const char *upstream(struct pool *pool, const char *version);
struct bytes read_file(struct pool *pool, const char *path); /* also packed with gzip */
/* NULL, or why not */
const char *try_read_file(struct pool *pool, const char *path, struct bytes *to);
bool update_data(const char *url, const char *path);
int compare_versions(const char *a, const char *b); /* the way dpkg does */
#define older(a, b) (compare_versions(a, b) < 0)

/* ---- answers ---- */

struct answer {
	const char *ip;
	int port;
	bool udp;
	const char *question;
	const char *error; /* NULL if there is an answer */
	int64_t time; /* 0: not known */
	int closed; /* 1 and 0: whether the other side hung up; -1: nobody looked */
	bool has_closed;
	struct bytes *parts;
	size_t n;
	/* not an answer, but what is known about the whole computer: see write_host() */
	const struct json *host;
};

struct answer *read_answers_file(struct pool *pool, const char *path, size_t *n);
void write_answer(FILE *to, const struct answer *answer, bool first);

/* ---- judge/: what the answers tell ---- */

enum how_known { NONE, UPSTREAM, EXACT, UNLISTED, FOREIGN, UNSURE, RELEASE };
enum { MAYBE = 1, LIKELY, CERTAIN }; /* how sure it is that one fix is missing */
enum { GUESS_MISSING = 1, GUESS_FIXED };

struct list {
	const char **in;
	size_t n;
};

/* What is known about one program behind one port. Port 0: the kernel or a library. */
struct verdict {
	int port;
	bool udp;
	const char *source;
	const char *version;
	int system; /* -1: not known */
	enum how_known kind;
	const char *how; /* "date", "build", "line", "mark", "key exchange" or NULL */
	struct source *about; /* NULL if nothing is known about it */
	unsigned char *level, *guess; /* for each fix of "about" */
	struct list group, weak; /* packages that are possible */
	bool has_group, has_weak, unknown, through, shared, has_limits;
	const char *least, *below;
};

struct report {
	int system; /* -1: not known */
	struct verdict *verdicts;
	size_t n;
	bool torn; /* its services show exact packages of different systems */
	bool apart; /* something in it belongs to another release, as in a container */
	bool has_span, mixed; /* mixed: its packages are from different times */
	double from, to; /* when the last update probably was; infinite at an open end */
};

struct report see(struct pool *pool, const struct data *data, struct answer *answers, size_t n);
void check_rules(void);

/* ---- ports.c: which ports belong together ---- */

int same_server(int port); /* the port without TLS that the same server has, or 0 */
int plain_port(int port); /* the port without TLS of the same service, or the port itself */
/* the port of the service that the program is known for, or the port itself */
int main_port(int port);

/* ---- ask/: what is asked ---- */

enum step_kind { SEND, WAIT, AGAIN, TLS, ANONYMOUS_TLS, BUILD };

struct step {
	enum step_kind kind;
	struct bytes data;
	/* makes the data from the answers so far; p is NULL if there is nothing to ask */
	struct bytes (*build)(struct pool *pool, const char *ip, const struct bytes *got, size_t n);
};

struct question {
	const char *name;
	struct step *steps;
	size_t n;
};

struct questions {
	struct question *in;
	size_t n;
};

extern const int usual_ports[], usual_udp_ports[];
extern const size_t n_usual_ports, n_usual_udp_ports;
struct questions questions_for(struct pool *pool, const char *ip, int port);
struct questions questions_for_udp(struct pool *pool, int port); /* each has one packet */
bool is_careful(int port, const char *question); /* not asked on level 1 */
bool is_needed(int port, const char *question, const struct answer *answers, size_t n);

/* ---- net/: connects, asks and keeps the answers ---- */

struct options {
	int level;
	double rate; /* new connections in a second, of all together */
	double timeout; /* seconds until a port without an answer counts as silent */
};

struct host {
	struct pool pool;
	const char *ip, *name; /* name: as the user wrote it */
	struct answer *answers;
	size_t n;
	bool alive, single; /* single: the user named it, and not only its network */
	int level; /* of the questions; 0: not known */
	bool unsure; /* only for kept answers: nobody wrote down whether everything was asked */
	/* more open ports than any computer has: something before it answers for all */
	bool endless;
	int *open; /* the open TCP ports */
	/* silent: ports without an answer; untried: ports that were left out after them */
	size_t n_open, silent, silent_udp, untried;
	const char *unfinished; /* NULL: everything was asked */
};

extern volatile bool stop_all; /* somebody pressed Ctrl-C, or the results cannot be written */
void start_net(void);
void look_at(struct host *host, const int *ports, size_t n, const int *udp_ports, size_t n_udp,
	     const struct options *options);

/* ---- output/: what the user gets ---- */

void write_host(FILE *to, const struct host *host, bool first);
void read_host(struct host *host, const struct json *from);

struct result {
	struct host *host;
	struct report report;
};

struct totals {
	/* silent: no answer; cut: silent, and not every port was tried */
	size_t certain, likely, inferred, maybe, fixed, alive, silent, unfinished, unknown, cut;
};

void count_result(const struct result *result, struct totals *totals);
void print_result(FILE *to, const struct result *result, bool color, bool verbose);
void print_totals(FILE *to, const struct totals *totals);
/* "hosts" is a second file for the part that comes last */
void write_json_start(FILE *to, const char *data_date, int level);
void write_json_result(FILE *to, FILE *hosts, const struct result *result, size_t *findings,
		       size_t number, bool knows_attacks);
void write_json_end(FILE *to, FILE *hosts, bool complete);

#endif
