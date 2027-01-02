/* What can be told about the installed packages from the raw answers alone, without a login?
 *
 * For each program: the source package, the version that it shows, and whether that is the exact package (EXACT),
 * only the version of the project (UPSTREAM), a package for which no fix is known or whose system is not known
 * (UNLISTED), a package that the distribution never had (FOREIGN), or a program that shows no version (RELEASE): then
 * every package of the release that the other services of the computer name is possible, less those that answer in
 * another way. UNSURE is a package that only the date of a file names, where no other service confirms the release.
 *
 * Every missing fix is then CERTAIN (the exact package is known and misses it), LIKELY (each package that is possible
 * misses it, but the program may come from elsewhere, such as a container) or MAYBE (some of them miss it, or only a
 * word and a version of the project name the release). "guess" parts MAYBE: what holds if the whole computer was last
 * updated at one time, which its exact packages tell. People can hold back single packages, so it stays a guess. */
#include "judge.h"

#include <string.h>

/* What the answers show by themselves: versions, dates of files, build numbers and lines of the source code */
static void say_shown(struct state *s, bool confirmed, const int *own, size_t n_own)
{
	struct pool *pool = s->pool;
	int system = s->v.system;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		int port = seen->answer->port;
		bool foreign = has(OTHERS, seen->text);

		for (size_t k = 0; k < seen->n_shown; k++) {
			const char *source = seen->shown[k].source, *version = seen->shown[k].version;
			struct said said = judge_version(pool, s->data, foreign && !strchr(version, '-') ? -1 : system, source, package_name(pool, version), NULL, 0);

			if (said.kind == UPSTREAM)
				never_certain(&said);
			said.through = is_passed_on(pool, seen, source);
			if (starts_with(source, "tomcat") && !on_port(own, n_own, port)) {
				bool elsewhere = false;

				for (size_t o = 0; o < s->n_seen; o++)
					elsewhere = elsewhere || (s->seen[o].answer->port != port && on_port(own, n_own, s->seen[o].answer->port) && is_shown(&s->seen[o], source, version));
				if (elsewhere)
					continue; /* the same one stands at its own port */
				lower_certainty(&said, MAYBE, MAYBE); /* its computer can be another one */
				said.group = (struct list){0};
				said.has_group = true;
			}
			set_said(s, port, seen->answer->udp, source, said);
		}
	}
	for (size_t i = 0; system >= 0 && i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		int port = seen->answer->port;
		size_t n;
		const struct dated *dates = dated_packages(s, seen, &n);
		struct match match;

		/* The date of a file names the package exactly; where the server also shows a version, both must agree. */
		for (size_t k = 0; k < n; k++) {
			const char *source = dates[k].source, *short_form;
			bool agree = dates[k].system == system, in[SYSTEMS] = {false};
			int homes = 0;
			struct said said;

			short_form = upstream(pool, dates[k].version);
			for (size_t v = 0; v < seen->n_shown; v++)
				if (same_words(family_of(pool, seen->shown[v].source), family_of(pool, source)))
					agree = agree && same_words(seen->shown[v].source, source) && is_start(short_form, upstream(pool, words(pool, "%s-0", package_name(pool, seen->shown[v].version))));
			if (!agree)
				continue;
			for (size_t o = 0; o < n; o++)
				if (same_words(dates[o].source, source) && !in[dates[o].system]) {
					in[dates[o].system] = true;
					homes++;
				}
			said = judge_version(pool, s->data, system, source, dates[k].version, NULL, 0);
			said.how = "date";
			if (!confirmed || homes != 1) { /* other releases can have this date */
				never_certain(&said);
				said.kind = confirmed ? said.kind : UNSURE;
				said.shared = homes > 1;
			}
			set_said(s, port, seen->answer->udp, source, said);
		}
		for (int k = 0; k < 2; k++) {
			const char *version = built_package(pool, source_of(s->data, system, build_sources[k]), seen);
			struct said said;

			if (!version || !is_shown(seen, build_sources[k], upstream(pool, version)))
				continue;
			said = judge_version(pool, s->data, system, build_sources[k], version, NULL, 0);
			said.how = "build";
			if (!confirmed) { /* another release can have the same package */
				never_certain(&said);
				said.kind = UNSURE;
			}
			set_said(s, port, seen->answer->udp, build_sources[k], said);
		}
		if (find("F(?:postmaster|backend_startup)\\.c\\0L(\\d+)", seen->text, 0, &match)) {
			const char *number = group(pool, seen->text, &match, 1);

			for (size_t l = 0; l < s->data->n_lines; l++) {
				const struct line_of_postgres *line = &s->data->lines[l];
				struct source *about = source_of(s->data, system, words(pool, "postgresql-%s", line->main));
				struct said said;

				if (!about || !line->n || !same_words(line->line, number))
					continue;
				said = judge_version(pool, s->data, system, about->name, line->versions[0], line->versions + 1, line->n - 1);
				never_certain(&said);
				said.how = "line";
				set_said(s, port, seen->answer->udp, about->name, said);
			}
		}
	}
}

struct verdict see(struct pool *pool, const struct data *data, struct answer *answers, size_t n)
{
	struct state s = {.pool = pool, .data = data};
	struct votes votes = {0};
	size_t n_own, n_list = 0;
	const int *own;
	bool confirmed, whole, proof;
	struct said **list;

	s.seen = read_answers(pool, answers, n, &s.n_seen);
	own = direct_ports(&s, &n_own);
	s.v.system = which_release(&s, &votes);
	confirmed = confirm_release(&s, &votes);
	s.v.apart = is_mixed(&s);
	proof = s.v.system >= 0 && (votes.proof[s.v.system] || (confirmed && votes.dates[s.v.system]));
	say_shown(&s, confirmed, own, n_own);
	if (s.v.system >= 0) {
		for (size_t i = 0; i < s.n_seen; i++)
			judge_hints(&s, &s.seen[i], own, n_own);
		for (size_t i = 0; i < s.n_seen; i++)
			if (!has_family(&s, s.seen[i].answer->port, "php") && is_behind(&s, s.seen[i].answer->port))
				for (size_t k = 0; k < data->n_sources[s.v.system]; k++) {
					struct source *about = &data->sources[s.v.system][k];
					struct said said;

					if (has("\\Aphp\\d\\.\\d\\z", bytes(about->name)) && !has_family(&s, s.seen[i].answer->port, "php") && judge_release(pool, about, NULL, NULL, &said))
						set_said(&s, s.seen[i].answer->port, false, about->name, said);
				}
		apply_terrapin(&s);
		apply_marks(&s);
		find_libraries(&s);
		find_started(&s);
		find_kernels(&s);
	}
	for (size_t i = 0; i < s.v.n; i++) {
		struct said *said = &s.v.said[i];

		if (!confirmed || s.v.apart) /* an exact package may be in a container: it says nothing about the other services */
			for (size_t f = 0; said->about && f < said->about->n_fixes; f++)
				if (said->level[f] == LIKELY)
					said->level[f] = MAYBE;
		if (!proof) {
			lower_certainty(said, LIKELY, MAYBE);
			said->kind = said->kind == EXACT ? UNSURE : said->kind;
		}
	}
	if (s.v.system < 0 || !votes.n_voices[s.v.system])
		return s.v;
	/* Without SSH everything can be in containers. Two programs that name this release speak for the computer, one only for its own port. */
	whole = !s.v.apart && ((proof && confirmed) || are_apart(pool, votes.voices[s.v.system], votes.n_voices[s.v.system]));
	list = take(pool, s.v.n * sizeof(*list));
	for (size_t i = 0; i < s.v.n; i++) {
		bool speaks = false;

		for (size_t k = 0; k < votes.n_voices[s.v.system]; k++)
			speaks = speaks || votes.voices[s.v.system][k].port == s.v.said[i].port;
		if (whole || speaks)
			list[n_list++] = &s.v.said[i];
	}
	guess_by_update(&s, list, n_list);
	return s.v;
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
