/* What can be told about the installed packages from the raw answers alone, without a login?
 *
 * For each program: the source package, the version that it shows, and whether that is the exact
 * package (EXACT), only the version of the project (UPSTREAM), a package for which no fix is known
 * or whose system is not known (UNLISTED), a package that the distribution never had (FOREIGN), or
 * a program that shows no version (RELEASE): then every package of the release that the other
 * services of the computer name is possible, less those that answer in another way. UNSURE is a
 * package that only the date of a file names, where no other service confirms the release.
 *
 * Every missing fix is then CERTAIN (the exact package is known and misses it), LIKELY (each
 * package that is possible misses it, but the program may come from elsewhere, such as a container)
 * or MAYBE (some of them miss it, or only a word and a version of the project name the release).
 * "guess" parts MAYBE: what holds if the whole computer was last updated at one time, which its
 * exact packages tell. People can hold back single packages, so it stays a guess. */
#include "judge.h"

#include <string.h>

/* Whether the same Tomcat also answers at a port of its own */
static bool has_own_port(const struct state *s, int port, const struct shown *shown)
{
	for (size_t i = 0; i < s->n_seen; i++) {
		int other = s->seen[i].answer->port;

		if (other != port && on_port(s->tomcats, s->n_tomcats, other) &&
		    is_shown(&s->seen[i], shown->source, shown->version))
			return true;
	}
	return false;
}

/* A program that shows its version */
static void judge_shown(struct state *s, const struct seen *seen, const struct shown *shown)
{
	int port = seen->answer->port;
	bool behind = starts_with(shown->source, "tomcat") &&
		      !on_port(s->tomcats, s->n_tomcats, port);
	bool foreign = !strchr(shown->version, '-') && has(OTHERS, seen->text);
	struct verdict verdict;

	if (behind && has_own_port(s, port, shown))
		return;
	verdict = judge_version(s->pool, s->data, foreign ? -1 : s->report.system, shown->source,
				package_name(s->pool, shown->version), NULL, 0);
	if (verdict.kind == UPSTREAM)
		never_certain(&verdict);
	verdict.through = is_passed_on(s->pool, seen, shown->source);
	if (behind) { /* it can run on another computer */
		lower_certainty(&verdict, MAYBE, MAYBE);
		verdict.group = (struct list){ 0 };
		verdict.has_group = true;
	}
	set_verdict(s, port, seen->answer->udp, shown->source, verdict);
}

/* Whether the versions that the answer shows allow this package */
static bool agrees(struct pool *pool, const struct seen *seen, const struct dated *dated)
{
	const char *version = upstream(pool, dated->version);

	for (size_t i = 0; i < seen->n_shown; i++) {
		const struct shown *shown = &seen->shown[i];
		const char *start;

		if (!same_words(family_of(pool, shown->source), family_of(pool, dated->source)))
			continue;
		start = upstream(pool, words(pool, "%s-0", package_name(pool, shown->version)));
		if (!same_words(shown->source, dated->source) || !is_start(version, start))
			return false;
	}
	return true;
}

/* How many releases have a package of this program with one of the dates */
static int count_releases(const struct dated *dates, size_t n, const char *source)
{
	bool in[SYSTEMS] = { false };
	int count = 0;

	for (size_t i = 0; i < n; i++)
		if (same_words(dates[i].source, source) && !in[dates[i].system]) {
			in[dates[i].system] = true;
			count++;
		}
	return count;
}

/* The port of the program that a file belongs to. The web pages of RabbitMQ say what runs at its
 * main port, if the version there is the same. */
static int port_of_file(struct state *s, int port, const struct dated *dated)
{
	const struct verdict *verdict = verdict_of(s, main_port(port), dated->source);

	return verdict && is_start(upstream(s->pool, dated->version), verdict->version) ?
		       main_port(port) :
		       port;
}

/* The date of a file names the package exactly. Where the server also shows a version, both must
 * agree. */
static void judge_dates(struct state *s, const struct seen *seen)
{
	size_t n;
	const struct dated *dates = dated_packages(s, seen, &n);

	for (size_t i = 0; i < n; i++) {
		const char *source = dates[i].source;
		struct verdict verdict;
		int releases, port = seen->answer->port;

		if (dates[i].system != s->report.system || !agrees(s->pool, seen, &dates[i]))
			continue;
		releases = count_releases(dates, n, source);
		verdict = judge_version(s->pool, s->data, s->report.system, source,
					dates[i].version, NULL, 0);
		verdict.how = "date";
		if (!s->confirmed || releases != 1) { /* other releases can have this date */
			never_certain(&verdict);
			verdict.kind = s->confirmed ? verdict.kind : UNSURE;
			verdict.shared = releases > 1;
		}
		if (main_port(port) != port) /* something in front of its pages does not show */
			never_certain(&verdict);
		set_verdict(s, port_of_file(s, port, &dates[i]), seen->answer->udp, source,
			    verdict);
	}
}

/* The build number of Redis and Valkey names the package exactly */
static void judge_build(struct state *s, const struct seen *seen, const char *source)
{
	const char *version =
		built_package(s->pool, source_of(s->data, s->report.system, source), seen);
	struct verdict verdict;

	if (!version || !is_shown(seen, source, upstream(s->pool, version)))
		return;
	verdict = judge_version(s->pool, s->data, s->report.system, source, version, NULL, 0);
	verdict.how = "build";
	if (!s->confirmed) { /* another release can have the same package */
		never_certain(&verdict);
		verdict.kind = UNSURE;
	}
	set_verdict(s, seen->answer->port, seen->answer->udp, source, verdict);
}

/* PostgreSQL names the line of its source code that refused. Some versions have it in common. */
static void judge_line(struct state *s, const struct seen *seen)
{
	struct match match;
	const char *number;

	if (!find("F(?:postmaster|backend_startup)\\.c\\0L(\\d+)", seen->text, 0, &match))
		return;
	number = group(s->pool, seen->text, &match, 1);
	for (size_t i = 0; i < s->data->n_lines; i++) {
		const struct line_of_postgres *line = &s->data->lines[i];
		const struct source *about = source_of(s->data, s->report.system,
						       words(s->pool, "postgresql-%s", line->main));
		struct verdict verdict;

		if (!about || !line->n || !same_words(line->line, number))
			continue;
		verdict = judge_version(s->pool, s->data, s->report.system, about->name,
					line->versions[0], line->versions + 1, line->n - 1);
		never_certain(&verdict);
		if (line->n > 1)
			verdict.version = ""; /* nobody knows which of them it is */
		verdict.how = "line";
		set_verdict(s, seen->answer->port, seen->answer->udp, about->name, verdict);
	}
}

/* An Apache with PHP that no page shows: each PHP of the release is possible. */
static void judge_hidden_php(struct state *s, int port)
{
	if (has_family(s, port, "php") || !is_behind(s, port))
		return;
	for (size_t i = 0; i < s->data->n_sources[s->report.system]; i++) {
		struct source *about = &s->data->sources[s->report.system][i];
		struct verdict verdict;

		if (has("\\Aphp\\d\\.\\d\\z", bytes(about->name)) && !has_family(s, port, "php") &&
		    judge_release(s->pool, about, NULL, NULL, &verdict))
			set_verdict(s, port, false, about->name, verdict);
	}
}

/* What needs the release: each step leaves fewer packages than the one before, or finds more
 * programs. */
static void judge_by_release(struct state *s)
{
	for (size_t i = 0; i < s->n_seen; i++) {
		judge_dates(s, &s->seen[i]);
		for (int k = 0; k < 2; k++)
			judge_build(s, &s->seen[i], build_sources[k]);
		judge_line(s, &s->seen[i]);
	}
	for (size_t i = 0; i < s->n_seen; i++)
		judge_hints(s, &s->seen[i]);
	for (size_t i = 0; i < s->n_seen; i++)
		judge_hidden_php(s, s->seen[i].answer->port);
	apply_terrapin(s);
	apply_marks(s);
	find_libraries(s);
	find_started(s);
	find_kernels(s);
}

/* Takes back what only holds if the whole computer is of this release */
static void lower_doubtful(struct state *s, bool proof)
{
	for (size_t i = 0; i < s->report.n; i++) {
		struct verdict *verdict = &s->report.verdicts[i];

		/* an exact package may be in a container: it says nothing about the others */
		if (!s->confirmed || s->report.apart)
			for (size_t f = 0; verdict->about && f < verdict->about->n_fixes; f++)
				if (verdict->level[f] == LIKELY)
					verdict->level[f] = MAYBE;
		if (!proof) {
			lower_certainty(verdict, LIKELY, MAYBE);
			verdict->kind = verdict->kind == EXACT ? UNSURE : verdict->kind;
		}
	}
}

static bool has_voice(const struct voice *voices, size_t n, int port)
{
	for (size_t i = 0; i < n; i++)
		if (voices[i].port == port)
			return true;
	return false;
}

/* Without SSH everything can be in containers. Two programs that name this release speak for the
 * computer, one only for its own port. */
static void guess_rest(struct state *s, bool proof)
{
	const struct voice *voices = s->votes.voices[s->report.system];
	size_t n_voices = s->votes.n_voices[s->report.system], n = 0;
	struct verdict **list;
	bool whole;

	if (!n_voices)
		return;
	/* Debian often makes an update for two releases in the same second. If another release
	 * shows itself, a date can be of that one. */
	if (s->report.apart && !proof)
		return;
	whole = !s->report.apart &&
		((proof && s->confirmed) || are_apart(s->pool, voices, n_voices));
	list = take(s->pool, s->report.n * sizeof(*list));
	for (size_t i = 0; i < s->report.n; i++)
		if (whole || has_voice(voices, n_voices, s->report.verdicts[i].port))
			list[n++] = &s->report.verdicts[i];
	guess_by_update(s, list, n);
}

struct report see(struct pool *pool, const struct data *data, struct answer *answers, size_t n)
{
	struct state s = { .pool = pool, .data = data };
	bool proof;

	s.seen = read_answers(pool, answers, n, &s.n_seen);
	s.tomcats = direct_ports(&s, &s.n_tomcats);
	s.report.system = which_release(&s);
	s.confirmed = confirm_release(&s);
	s.report.apart = is_mixed(&s);
	for (size_t i = 0; i < s.n_seen; i++)
		for (size_t k = 0; k < s.seen[i].n_shown; k++)
			judge_shown(&s, &s.seen[i], &s.seen[i].shown[k]);
	if (s.report.system >= 0)
		judge_by_release(&s);
	proof = s.report.system >= 0 &&
		(s.votes.proof[s.report.system] || (s.confirmed && s.votes.dates[s.report.system]));
	lower_doubtful(&s, proof);
	if (s.report.system >= 0)
		guess_rest(&s, proof);
	return s.report;
}

/* Makes every pattern ready, so that a wrong one shows at once */
void check_rules(void)
{
	struct bytes none = BYTES("");

	for (int i = 0; i < SYSTEMS; i++) {
		has(systems[i].ssh_end, none);
		has(systems[i].ssh, none);
		has(systems[i].mark, none);
		has(systems[i].greeting, none);
	}
	for (size_t i = 0; i < n_rules; i++)
		has(rules[i].pattern, none);
	for (size_t i = 0; i < n_hints; i++)
		has(hints[i].pattern, none);
	for (size_t i = 0; i < n_pages; i++)
		has(pages[i].pattern, none);
	for (size_t i = 0; i < n_marks; i++) {
		if (marks[i].whole)
			has(marks[i].whole, none);
		if (marks[i].names_family)
			has(marks[i].names_family, none);
		has(marks[i].old, none);
		has(marks[i].new, none);
	}
	for (size_t i = 0; i < n_libraries; i++) {
		has(libraries[i].users, none);
		has(libraries[i].ready, none);
		has(libraries[i].old, none);
		has(libraries[i].new, none);
	}
}
