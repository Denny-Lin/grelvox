/* What the files share that judge the answers. see.c calls the others: see() there shows the order.
 */
#ifndef JUDGE_H
#define JUDGE_H

#include "../rules.h"

#define DAY 86400

struct shown {
	const char *source, *version;
};

/* One answer and what the rules read in it */
struct seen {
	const struct answer *answer;
	struct bytes *parts;
	size_t n_parts;
	struct bytes text, spoken, head; /* head: a line end and then "spoken" */
	struct shown *shown;
	size_t n_shown;
};

/* (port, program) that name a package of the release */
struct voice {
	int port;
	const char *program;
};

/* Which release it is: each exact package has 100 votes, a date 50, a name 5, a version of the
 * project 3. The SSH server at port 22 has 10,000. */
struct votes {
	int of[SYSTEMS];
	bool voted[SYSTEMS], proof[SYSTEMS], dates[SYSTEMS], words[SYSTEMS];
	struct voice *voices[SYSTEMS];
	size_t n_voices[SYSTEMS];
};

struct dated {
	int system;
	const char *source, *version;
};

/* All that is known about one computer while it is judged */
struct state {
	struct pool *pool;
	const struct data *data;
	struct seen *seen;
	size_t n_seen;
	struct votes votes;
	bool confirmed; /* its SSH server belongs to the release */
	const int *tomcats; /* the ports where Tomcat itself answers */
	size_t n_tomcats;
	struct report report;
	size_t room;
};

/* ---- names.c: names and versions of packages, and lists of them ---- */

bool same_words(const char *a, const char *b);
bool in_list(const struct list *list, const char *word);
void add_word(struct pool *pool, struct list *list, const char *word);
bool on_port(const int *ports, size_t n, int port);
const char *family_of(struct pool *pool, const char *source);
bool is_start(const char *version, const char *start);
const char *replace_all(struct pool *pool, const char *pattern, const char *from, const char *with);
const char *package_name(struct pool *pool, const char *version);
const char *without_update(struct pool *pool, const char *version);
const int64_t *day_of(const struct day *days, size_t n, const char *version);
const char *page_of(const char *source);
bool is_known(const struct source *about, const char *version);
bool is_package(const struct source *about, const char *version);

/* ---- shown.c: what one answer shows by itself: programs and their versions ---- */

struct seen *read_answers(struct pool *pool, struct answer *answers, size_t n, size_t *n_seen);
bool is_shown(const struct seen *seen, const char *source, const char *version);
bool is_passed_on(struct pool *pool, const struct seen *seen, const char *source);

/* ---- dates.c: dates in the answers and build numbers, which name a package ---- */

extern const char *const build_sources[2]; /* programs that show a build number */
struct dated *dated_packages(const struct state *s, const struct seen *seen, size_t *n);
const char *built_package(struct pool *pool, const struct source *about, const struct seen *seen);

/* ---- missing.c: what is said about one program: which repairs it misses, and how certain that is
 * ---- */

struct verdict *verdict_of(struct state *s, int port, const char *source);
void set_verdict(struct state *s, int port, bool udp, const char *source, struct verdict verdict);
bool has_family(struct state *s, int port, const char *name);
bool is_missing(const struct fix *fix, const char *version);
void weigh_fixes(struct verdict *verdict, const struct list *same, int all);
void lower_certainty(struct verdict *verdict, int from, int to);
void never_certain(struct verdict *verdict);
struct verdict judge_version(struct pool *pool, const struct data *data, int system,
			     const char *source, const char *version, const char *const *others,
			     size_t n_others);
bool judge_release(struct pool *pool, struct source *about, const char *least, const char *below,
		   struct verdict *out);

/* ---- signs.c: signs that leave fewer packages: answers that a repair has changed, and the time of
 * the start ---- */

int *direct_ports(struct state *s, size_t *n);
bool is_behind(struct state *s, int port);
void judge_hints(struct state *s, const struct seen *seen);
void apply_terrapin(struct state *s);
void apply_marks(struct state *s);
void find_started(struct state *s);

/* ---- library.c: the library for TLS that the services use ---- */

void find_libraries(struct state *s);

/* ---- kernel.c: the kernel that runs ---- */

void find_kernels(struct state *s);

/* ---- updated.c: when the computer was last updated, and what follows from that ---- */

void guess_by_update(struct state *s, struct verdict **list, size_t n);

/* ---- system.c: which release of Ubuntu or Debian the computer has ---- */

int which_release(struct state *s);
bool confirm_release(struct state *s);
bool is_mixed(struct state *s);
bool are_apart(struct pool *pool, const struct voice *voices, size_t n);

#endif
