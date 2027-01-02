/* When the computer was last updated, and what follows from that */
#include "judge.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define SLACK (7 * DAY) /* between two packages, half of it for each. Updates come in parts to some computers, and not every computer asks each day */

struct line {
	const char *version;
	double made, following;
};

struct span {
	double from, to;
};

static int by_version(const void *a, const void *b)
{
	return compare_versions(((const struct line *)a)->version, ((const struct line *)b)->version);
}

/* Each version with the time when people could get it and the time when the next one came that is installed by itself, oldest first */
static struct line *lines_of_updates(struct pool *pool, const struct source *about, size_t *n)
{
	struct list names = {0};
	struct line *out;
	double following = INFINITY, soon = INFINITY, came = 0;
	bool *has_day;

	*n = 0;
	if (!about || !about->n_times)
		return NULL;
	for (size_t i = 0; i < about->n_times; i++)
		add_word(pool, &names, about->times[i].version);
	for (size_t i = 0; i < about->n_versions; i++)
		if (!strstr(about->versions[i].name, "~esm") && !strstr(about->versions[i].name, "+esm"))
			add_word(pool, &names, about->versions[i].name);
	out = take(pool, names.n * sizeof(*out));
	has_day = take(pool, names.n);
	for (size_t i = 0; i < names.n; i++)
		out[i].version = names.in[i];
	qsort(out, names.n, sizeof(*out), by_version);
	for (size_t i = names.n; i-- > 0;) { /* the lists can name one later than the next one, which took its place before it came */
		const int64_t *time = day_of(about->times, about->n_times, out[i].version), *secure = day_of(about->secure, about->n_secure, out[i].version);
		int64_t next = secure ? *secure : time ? *time : 0; /* Ubuntu installs only security updates by itself */

		has_day[i] = time != NULL;
		if (time && (double)*time < soon)
			soon = (double)*time;
		out[i].made = soon;
		out[i].following = following;
		if (next && (double)next < following)
			following = (double)next;
	}
	for (size_t i = 0; i < names.n; i++) { /* one without a day came at the earliest with the one before it */
		if (!has_day[i])
			out[i].made = came;
		came = out[i].made;
	}
	*n = names.n;
	return out;
}

/* Parts the MAYBE of a computer by the time of its last update, which its exact packages tell. In public error reports of
 * Ubuntu, 860 such words on a missing fix for 26 computers that were behind: 98 of 100 were true, and one computer had wrong
 * ones. Only two of the 26 were servers, so for servers nothing is proven. None had Debian.
 * It is wrong for a program that was installed or updated alone or held back, and for one in a container or on a computer
 * behind this one: often nothing seen from outside shows that. */
void guess_by_update(struct state *s, struct said **list, size_t n_list)
{
	struct pool *pool = s->pool;
	struct span *spans = take(pool, sizeof(*spans)); /* when the last update can have been */
	struct line **lines = take(pool, n_list * sizeof(*lines));
	size_t *n_lines = take(pool, n_list * sizeof(*n_lines)), n_spans = 1;
	struct list *fits = take(pool, n_list * sizeof(*fits));

	spans[0] = (struct span){-INFINITY, INFINITY};
	for (size_t i = 0; i < n_list; i++) {
		const struct said *said = list[i];
		/* Only an exact package tells the time: a program that shows the version of its project can come from a container. */
		bool exact = said->kind == EXACT || (said->how && (same_words(said->how, "date") || same_words(said->how, "build")));
		struct list mine = {0};
		size_t n, kept = 0;
		struct line *line = lines_of_updates(pool, source_of(s->data, s->v.system, said->source), &n);

		if (exact)
			add_word(pool, &mine, plain(pool, said->version));
		for (size_t k = 0; !exact && k < said->group.n; k++)
			add_word(pool, &mine, plain(pool, said->group.in[k]));
		for (size_t k = 0; k < n; k++)
			if (in_list(&mine, plain(pool, line[k].version))) {
				line[kept] = line[k];
				line[kept].made -= SLACK / 2.0;
				/* a kernel or a library (no port) that still runs says nothing about what was installed after it */
				line[kept].following = said->port ? line[kept].following + SLACK / 2.0 : INFINITY;
				kept++;
			}
		lines[i] = line;
		n_lines[i] = kept;
		if (exact && kept && !said->through) {
			struct span *next = take(pool, n_spans * kept * sizeof(*next));
			size_t n_next = 0;

			for (size_t a = 0; a < n_spans; a++)
				for (size_t k = 0; k < kept; k++) {
					struct span one = {fmax(spans[a].from, line[k].made), fmin(spans[a].to, line[k].following)};
					bool twice = false;

					for (size_t b = 0; b < n_next; b++)
						twice = twice || (next[b].from == one.from && next[b].to == one.to);
					if (one.from <= one.to && !twice)
						next[n_next++] = one;
				}
			spans = next;
			n_spans = n_next;
		}
	}
	s->v.mixed = !n_spans;
	for (size_t i = 0; i < n_list; i++) {
		for (size_t k = 0; k < n_lines[i]; k++)
			for (size_t a = 0; a < n_spans; a++)
				if (lines[i][k].made <= spans[a].to && spans[a].from <= lines[i][k].following)
					add_word(pool, &fits[i], lines[i][k].version);
		if (n_lines[i] && !fits[i].n && !list[i]->through)
			s->v.mixed = true;
	}
	if (s->v.mixed)
		return;
	s->v.from = INFINITY;
	s->v.to = -INFINITY;
	for (size_t a = 0; a < n_spans; a++) {
		s->v.from = fmin(s->v.from, spans[a].from);
		s->v.to = fmax(s->v.to, spans[a].to);
	}
	s->v.has_span = s->v.from > -INFINITY;
	for (size_t i = 0; i < n_list; i++) {
		struct said *said = list[i];
		struct list same = {0};

		for (size_t k = 0; k < fits[i].n; k++)
			if (!said->has_weak || in_list(&said->weak, fits[i].in[k])) /* "weak": from an answer that a setting can change too */
				add_word(pool, &same, fits[i].in[k]);
		if (said->kind == EXACT || !same.n || !said->about) /* without one the program is from another time, or the owner set something */
			continue;
		for (size_t k = 0; k < said->group.n; k++)
			if (strstr(said->group.in[k], "esm")) /* those for subscribers of Ubuntu have no day */
				add_word(pool, &same, said->group.in[k]);
		for (size_t f = 0; f < said->about->n_fixes; f++) {
			size_t missing = 0;

			if (said->level[f] != MAYBE)
				continue;
			for (size_t k = 0; k < same.n; k++)
				missing += is_missing(&said->about->fixes[f], same.in[k]);
			said->guess[f] = missing == same.n ? GUESS_MISSING : !missing ? GUESS_FIXED : 0;
		}
	}
}
