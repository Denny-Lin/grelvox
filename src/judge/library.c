/* The library that a service uses for TLS, at port 0. Only services that name this release, or
 * whose exact package is known, count, for a container has its own library; one of the same release
 * looks the same. A service that was not started again still has the old one, so the newest answer
 * counts: this is what runs, not what is installed. */
#include "judge.h"

/* What the answers to one question show: the library before the repair or after it, or both if two
 * services differ */
enum library_shown { NO_SIGN = 0, BEFORE = 1, AFTER = 2 };

/* Whether older releases show this program in the same way */
static bool is_doubtful(const struct state *s, const struct verdict *verdict)
{
	if (verdict->unknown)
		return true;
	return same_words(verdict->source, "postfix") && !systems[s->report.system].own_postfix &&
	       verdict->has_limits && !verdict->least && !verdict->below;
}

/* Whether the program at this port uses the library of this release */
static bool uses_library(const struct state *s, int port, const char *users)
{
	bool exact = false, mine = false, named = false, doubt = false;

	for (size_t i = 0; i < s->report.n; i++) {
		const struct verdict *verdict = &s->report.verdicts[i];

		if (verdict->port != port || !has(users, bytes(verdict->source)))
			continue;
		mine = true;
		exact = exact || (verdict->kind == EXACT && !verdict->shared);
		doubt = doubt || is_doubtful(s, verdict);
	}
	if (!mine)
		return false;
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		if (seen->answer->port != port)
			continue;
		if (has(CACHE, seen->head)) /* the library is that of the program in front */
			return false;
		named = named || has(systems[s->report.system].greeting, seen->spoken);
	}
	return exact || (named && !doubt);
}

static unsigned look_at_library(const struct state *s, const struct library *library)
{
	unsigned shown = NO_SIGN;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		struct bytes last, before_last;

		if (!same_words(seen->answer->question, library->question) || !seen->n_parts)
			continue;
		last = seen->parts[seen->n_parts - 1];
		before_last = seen->n_parts > 1 ? seen->parts[seen->n_parts - 2] : BYTES("");
		if (!has(library->ready, before_last) ||
		    !uses_library(s, seen->answer->port, library->users))
			continue;
		if (has(library->old, last))
			shown |= BEFORE;
		else if (has(library->new, last))
			shown |= AFTER;
	}
	return shown;
}

/* The packages from after the repair, or those from before it */
static struct list packages_with(struct pool *pool, const struct list *from,
				 const struct border *border, bool after)
{
	struct list out = { 0 };

	for (size_t i = 0; i < from->n; i++)
		if (after ? older(border->last, from->in[i]) : older(from->in[i], border->first))
			add_word(pool, &out, from->in[i]);
	return out;
}

void find_libraries(struct state *s)
{
	struct source *about = source_of(s->data, s->report.system, "openssl");
	struct list kept = { 0 };
	struct verdict whole;

	if (!about || !judge_release(s->pool, about, NULL, NULL, &whole))
		return;
	for (size_t i = 0; i < n_libraries; i++) {
		const struct border *border =
			&systems[s->report.system].borders[libraries[i].border];
		const struct list *known = kept.n ? &kept : &whole.group;
		unsigned shown = border->last ? look_at_library(s, &libraries[i]) : NO_SIGN;
		struct list same;

		if (shown == NO_SIGN)
			continue;
		same = packages_with(s->pool, known, border, shown & AFTER);
		if (!same.n) /* services with two libraries: the newer one */
			same = packages_with(s->pool, &whole.group, border, true);
		kept = same.n ? same : *known;
	}
	if (!kept.n)
		return;
	whole.how = "mark";
	whole.group = kept;
	weigh_fixes(&whole, &kept, LIKELY);
	set_verdict(s, 0, false, "openssl", whole);
}
