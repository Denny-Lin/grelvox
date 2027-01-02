/* What the files share that do what the user wants */
#ifndef WORK_H
#define WORK_H

#include "grelvox.h"

#include <pthread.h>

struct network {
	int family, bits;
	unsigned char address[16];
};

struct targets {
	struct pool pool;
	struct target {
		const char *ip, *name;
		const char *problem; /* why nobody can look at it, or NULL */
		bool single; /* not only a part of a network */
	} *in;
	size_t n, room;
	struct network * not ;
	size_t n_not;
};

/* What is done, and how far it is */
struct work {
	struct data data;
	struct targets targets;
	struct options options;
	const int *ports, *udp_ports;
	size_t n_ports, n_udp_ports;
	size_t next, finished, findings, written;
	FILE *json, *json_hosts, *saved, *table;
	bool color, verbose, progress, first_saved;
	int failed; /* the error when the results could not be written */
	struct totals totals;
	pthread_mutex_t lock;
};

/* What the user wants, apart from the targets and how to ask them */
struct request {
	/* NULL: not named. "again": answers to judge again */
	const char *data, *json, *save, *again, *ports;
	const char **lists; /* the files with targets that were read */
	size_t n_lists;
	bool update, dry, quiet, targets_named;
	bool usual; /* "data" is the usual file, because none was named */
	bool no_output; /* the shell closed it */
	int found; /* what the program ends with if an update is missing, or 0 */
};

/* ---- targets.c ---- */

void read_target(struct targets *t, const char *from);
void add_not(struct targets *t, const char *from);
/* the words of a file */
void read_words_of(struct targets *t, const char *path,
		   void (*what)(struct targets *, const char *));
/* with commas between */
void read_list(struct targets *t, const char *list, void (*what)(struct targets *, const char *));
void tidy_targets(struct targets *t);
int *read_ports(struct pool *pool, const char *from, size_t *n);

/* ---- options.c ---- */

extern const char help[];
bool read_options(struct request *r, struct work *w, int argc, char **argv);

/* ---- scan.c ---- */

void finish(struct work *w, struct host *host, struct report report);
void scan(struct work *w);

/* ---- recheck.c, dry_run.c ---- */

void recheck(struct work *w, const struct answer *all, size_t n);
void dry_run(const struct work *w);

#endif
