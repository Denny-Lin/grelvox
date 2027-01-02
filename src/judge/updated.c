/* When the computer was last updated, and what follows from that */
#include "judge.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Between two packages, half of it for each. Updates come in parts to some computers, and not every
 * computer asks each day. */
#define SLACK (7 * DAY)

struct update {
	const char *version;
	double made, following;
};

struct span {
	double from, to;
};

static int by_version(const void *a, const void *b)
{
	return compare_versions(((const struct update *)a)->version,
				((const struct update *)b)->version);
}

/* Each version with the time when people could get it and the time when the next one came that is
 * installed by itself, oldest first */
static struct update *lines_of_updates(struct pool *pool, const struct source *about, size_t *n)
{
	struct list names = { 0 };
	struct update *out;
	double following = INFINITY, soon = INFINITY, came = 0;
	bool *has_day;

	*n = 0;
	if (!about || !about->n_times)
		return NULL;
	for (size_t i = 0; i < about->n_times; i++)
		add_word(pool, &names, about->times[i].version);
	for (size_t i = 0; i < about->n_versions; i++)
		if (!strstr(about->versions[i].name, "~esm") &&
		    !strstr(about->versions[i].name, "+esm"))
			add_word(pool, &names, about->versions[i].name);
	out = take(pool, names.n * sizeof(*out));
	has_day = take(pool, names.n);
	for (size_t i = 0; i < names.n; i++)
		out[i].version = names.in[i];
	qsort(out, names.n, sizeof(*out), by_version);
	/* the lists can name one later than the next one, which took its place before it came */
	for (size_t i = names.n; i-- > 0;) {
		const int64_t *time = day_of(about->times, about->n_times, out[i].version),
			      *secure = day_of(about->secure, about->n_secure, out[i].version);
		/* Ubuntu installs only security updates by itself */
		int64_t next = secure ? *secure : time ? *time : 0;

		has_day[i] = time != NULL;
		if (time && (double)*time < soon)
			soon = (double)*time;
		out[i].made = soon;
		out[i].following = following;
		if (next && (double)next < following)
			following = (double)next;
	}
	/* one without a day came at the earliest with the one before it */
	for (size_t i = 0; i < names.n; i++) {
		if (!has_day[i])
			out[i].made = came;
		came = out[i].made;
	}
	*n = names.n;
	return out;
}

/* One program of the computer, with the packages that are possible for it */
struct part {
	struct verdict *verdict;
	/* only an exact package tells the time: a version alone can come from a container */
	bool exact;
	struct update *lines; /* when each of the packages was the newest */
	size_t n_lines;
	struct list fits; /* those that were at the time of the last update */
};

/* The times in which the last update can have been */
struct spans {
	struct span *in;
	size_t n;
};

/* A kernel, a library (no port) or a Java that still runs says nothing about what was installed
 * after it: an update does not start them again. */
static bool runs_on(const struct verdict *verdict)
{
	return !verdict->port || same_words(verdict->source, "openjdk-lts");
}

static struct part read_part(const struct state *s, struct verdict *verdict)
{
	struct part part = { .verdict = verdict };
	struct list mine = { 0 };
	size_t n;

	part.exact = verdict->kind == EXACT ||
		     (verdict->how &&
		      (same_words(verdict->how, "date") || same_words(verdict->how, "build")));
	if (part.exact)
		add_word(s->pool, &mine, plain(s->pool, verdict->version));
	for (size_t i = 0; !part.exact && i < verdict->group.n; i++)
		add_word(s->pool, &mine, plain(s->pool, verdict->group.in[i]));
	part.lines = lines_of_updates(s->pool,
				      source_of(s->data, s->report.system, verdict->source), &n);
	for (size_t i = 0; i < n; i++) {
		struct update line = part.lines[i];

		if (!in_list(&mine, plain(s->pool, line.version)))
			continue;
		line.made -= SLACK / 2.0;
		line.following = runs_on(verdict) ? INFINITY : line.following + SLACK / 2.0;
		part.lines[part.n_lines++] = line;
	}
	return part;
}

static void add_span(struct spans *spans, struct span one)
{
	if (one.from > one.to)
		return;
	for (size_t i = 0; i < spans->n; i++)
		if (spans->in[i].from == one.from && spans->in[i].to == one.to)
			return;
	spans->in[spans->n++] = one;
}

/* What is left of the times if this program was there too */
static struct spans narrow(struct pool *pool, const struct spans *spans, const struct part *part)
{
	struct spans out = { .in = take(pool, spans->n * part->n_lines * sizeof(*out.in)) };

	for (size_t i = 0; i < spans->n; i++)
		for (size_t k = 0; k < part->n_lines; k++)
			add_span(&out,
				 (struct span){ fmax(spans->in[i].from, part->lines[k].made),
						fmin(spans->in[i].to, part->lines[k].following) });
	return out;
}

static void find_fits(struct pool *pool, struct part *part, const struct spans *spans)
{
	for (size_t k = 0; k < part->n_lines; k++)
		for (size_t i = 0; i < spans->n; i++)
			if (part->lines[k].made <= spans->in[i].to &&
			    spans->in[i].from <= part->lines[k].following)
				add_word(pool, &part->fits, part->lines[k].version);
}

static void set_span(struct report *report, const struct spans *spans)
{
	report->from = INFINITY;
	report->to = -INFINITY;
	for (size_t i = 0; i < spans->n; i++) {
		report->from = fmin(report->from, spans->in[i].from);
		report->to = fmax(report->to, spans->in[i].to);
	}
	report->has_span = report->from > -INFINITY;
}

/* Parts the MAYBE of one program: what all packages miss that fit the time, and what none of them
 * misses */
static void guess_part(struct pool *pool, const struct part *part)
{
	struct verdict *verdict = part->verdict;
	struct list same = { 0 };

	if (verdict->kind == EXACT || !verdict->about)
		return;
	for (size_t i = 0; i < part->fits.n; i++)
		/* "weak": from an answer that a setting can change too */
		if (!verdict->has_weak || in_list(&verdict->weak, part->fits.in[i]))
			add_word(pool, &same, part->fits.in[i]);
	if (!same.n) /* the program is from another time, or the owner set something */
		return;
	for (size_t i = 0; i < verdict->group.n; i++)
		/* those for subscribers of Ubuntu have no day */
		if (strstr(verdict->group.in[i], "esm"))
			add_word(pool, &same, verdict->group.in[i]);
	for (size_t f = 0; f < verdict->about->n_fixes; f++) {
		size_t missing = 0;

		if (verdict->level[f] != MAYBE)
			continue;
		for (size_t i = 0; i < same.n; i++)
			missing += is_missing(&verdict->about->fixes[f], same.in[i]);
		verdict->guess[f] = missing == same.n ? GUESS_MISSING : !missing ? GUESS_FIXED : 0;
	}
}

/* Parts the MAYBE of a computer by the time of its last update, which its exact packages tell. In
 * public error reports of Ubuntu, 860 such words on a missing fix for 26 computers that were
 * behind: 98 of 100 were true, and one computer had wrong ones. Only two of the 26 were servers, so
 * for servers nothing is proven. None had Debian. It is wrong for a program that was installed or
 * updated alone or held back, and for one in a container or on a computer behind this one: often
 * nothing seen from outside shows that. */
void guess_by_update(struct state *s, struct verdict **list, size_t n)
{
	struct part *parts = take(s->pool, n * sizeof(*parts));
	struct span always = { -INFINITY, INFINITY };
	struct spans spans = { &always, 1 };

	for (size_t i = 0; i < n; i++) {
		parts[i] = read_part(s, list[i]);
		if (parts[i].exact && parts[i].n_lines && !list[i]->through)
			spans = narrow(s->pool, &spans, &parts[i]);
	}
	s->report.mixed = !spans.n;
	for (size_t i = 0; i < n; i++) {
		find_fits(s->pool, &parts[i], &spans);
		if (parts[i].n_lines && !parts[i].fits.n && !list[i]->through)
			s->report.mixed = true;
	}
	if (s->report.mixed)
		return;
	set_span(&s->report, &spans);
	for (size_t i = 0; i < n; i++)
		guess_part(s->pool, &parts[i]);
}
