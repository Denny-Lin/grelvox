/* Which release of Ubuntu or Debian the computer has */
#include "judge.h"

#include <string.h>

static void add_voice(struct pool *pool, struct votes *votes, int system, int port, const char *source)
{
	const char *program = family_of(pool, source);
	size_t n = votes->n_voices[system];

	for (size_t i = 0; i < n; i++)
		if (votes->voices[system][i].port == port && same_words(votes->voices[system][i].program, program))
			return;
	if (!(n & (n - 1))) /* 0 or a power of two: full */
		votes->voices[system] = more(pool, votes->voices[system], n * sizeof(struct voice), (n ? n * 2 : 1) * sizeof(struct voice));
	votes->voices[system][votes->n_voices[system]++] = (struct voice){port, program};
}

static void add_votes(struct votes *votes, int system, int number)
{
	votes->of[system] += number;
	votes->voted[system] = true;
}

/* A version as it is shown, for one source of one release */
static void vote_for_version(struct state *s, struct votes *votes, const struct seen *seen, const char *source, const char *version, int system, const struct source *about)
{
	const char *mine = plain(s->pool, version), *short_form = upstream(s->pool, version);
	bool known = false, past = false, project = false;

	for (size_t i = 0; about && i < about->n_versions; i++) {
		known = known || same_words(about->versions[i].plain, mine);
		project = project || same_words(about->versions[i].upstream, short_form);
	}
	for (size_t i = 0; about && i < about->n_past; i++)
		past = past || same_words(about->past[i].plain, mine);
	if (strchr(version, '-') && (known || past)) {
		add_votes(votes, system, known ? 100 : 50);
		votes->proof[system] = true;
		if (seen->answer->port == 22 && same_words(source, "openssh") && !has(OTHERS, seen->text))
			add_votes(votes, system, 10000); /* the computer itself: what stands at other ports can run in a container */
		if (!is_passed_on(s->pool, seen, source))
			add_voice(s->pool, votes, system, seen->answer->port, source);
		if (!known && project)
			add_votes(votes, system, 3);
	} else if (project) {
		add_votes(votes, system, 3);
	}
}

int which_release(struct state *s, struct votes *votes)
{
	struct pool *pool = s->pool;
	bool foreign = false;
	int best = -1, exact = 0;
	bool tie = false;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		size_t n;
		const struct dated *dates = dated_packages(s, seen, &n);

		foreign = foreign || has(OTHERS, seen->text);
		for (size_t k = 0; k < n; k++) {
			add_votes(votes, dates[k].system, 50);
			votes->dates[dates[k].system] = true;
			add_voice(pool, votes, dates[k].system, seen->answer->port, dates[k].source);
		}
		for (int system = 0; system < SYSTEMS; system++)
			for (int k = 0; k < 2; k++) {
				const char *version = built_package(pool, source_of(s->data, system, build_sources[k]), seen);

				if (version && is_shown(seen, build_sources[k], upstream(pool, version)))
					add_voice(pool, votes, system, seen->answer->port, build_sources[k]);
			}
	}
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		for (size_t k = 0; k < seen->n_shown; k++) {
			const char *source = seen->shown[k].source, *version = package_name(pool, seen->shown[k].version);
			const char *dot = strchr(version, '.'), *end = dot ? strchr(dot + 1, '.') : NULL;
			const char *longer = words(pool, "%s-%.*s", source, (int)(end ? (size_t)(end - version) : strlen(version)), version);

			for (int system = 0; system < SYSTEMS; system++) {
				vote_for_version(s, votes, seen, source, version, system, source_of(s->data, system, source));
				vote_for_version(s, votes, seen, source, version, system, source_of(s->data, system, longer));
				/* Only the computer itself: a single program can be left from before an upgrade. */
				if (strstr(version, systems[system].backport) && seen->answer->port == 22 && same_words(source, "openssh") && !has(OTHERS, seen->text)) {
					add_votes(votes, system, 10000);
					votes->proof[system] = true;
				}
			}
		}
		for (int system = 0; system < SYSTEMS; system++)
			if (has(systems[system].family, seen->spoken)) {
				add_votes(votes, system, 5);
				votes->words[system] = votes->words[system] || !foreign;
			}
	}
	for (int system = 0; system < SYSTEMS; system++) {
		if (!votes->voted[system])
			continue;
		tie = best >= 0 && (votes->of[system] == votes->of[best] || (tie && votes->of[system] < votes->of[best]));
		if (best < 0 || votes->of[system] > votes->of[best])
			best = system;
	}
	for (int system = 0; tie && system < SYSTEMS; system++)
		exact += votes->of[system] == votes->of[best] && votes->proof[system];
	s->v.torn = exact > 1;
	return best >= 0 && !tie && (votes->proof[best] || votes->dates[best] || votes->words[best]) ? best : -1;
}

/* Whether an SSH package belongs to this release, also when somebody changed it: "3ubuntu0.10+Fips1" */
static bool is_own_ssh(struct state *s, int system, const char *version)
{
	const struct source *about = source_of(s->data, system, "openssh");

	if (has(systems[system].ssh, bytes(version)))
		return true;
	for (size_t v = 0; about && v < about->n_versions; v++) {
		const char *begin = without_update(s->pool, about->versions[v].name);

		if (starts_with(version, begin) && has(systems[system].ssh_end, bytes(version + strlen(begin))))
			return true;
	}
	return false;
}

/* Each release has its own version of OpenSSH. Another one means another release, whatever a date or a word says: Debian
 * gives updates for two releases the same date. The server at port 22 decides, or else one that names its whole package:
 * another one can run in a container. */
bool confirm_release(struct state *s, const struct votes *votes)
{
	bool fitting[3] = {false}, other[3] = {false};
	int system = s->v.system;
	bool elsewhere = false; /* an SSH server names a package that this release never had */

	if (system < 0)
		return false;
	for (size_t i = 0; i < s->n_seen; i++)
		for (size_t k = 0; k < s->seen[i].n_shown; k++) {
			const struct shown *shown = &s->seen[i].shown[k];
			const char *mine, *form;
			const struct source *about;
			bool is_package, fits = false;
			int weight;

			if (!same_words(shown->source, "openssh") || has(OTHERS, s->seen[i].text))
				continue;
			mine = package_name(s->pool, shown->version);
			is_package = strchr(mine, '-') != NULL;
			form = is_package ? without_update(s->pool, mine) : upstream(s->pool, mine);
			about = source_of(s->data, system, "openssh");
			fits = strstr(mine, systems[system].backport) != NULL;
			for (size_t v = 0; about && v < about->n_versions; v++)
				fits = fits || same_words(is_package ? without_update(s->pool, about->versions[v].name) : about->versions[v].upstream, form);
			elsewhere = elsewhere || (is_package && !fits && !is_own_ssh(s, system, mine));
			weight = s->seen[i].answer->port == 22 ? 2 : is_package;
			fitting[weight] = fitting[weight] || fits;
			other[weight] = other[weight] || !fits;
		}
	for (int weight = 2; weight >= 0; weight--) {
		if (other[weight]) {
			s->v.system = -1;
			/* Two exact packages that do not belong together. A server built at home names none. */
			s->v.torn = elsewhere && (fitting[1] || fitting[2] || votes->proof[system]);
			return false;
		}
		if (fitting[weight])
			return true;
	}
	return false;
}

/* Whether a package other than OpenSSH was made for another release. One that is not known can also come from the project
 * itself: only a name tells, or "ubuntu" in a version that this release never had. */
static bool is_foreign(struct state *s, const char *source, const char *version)
{
	const char *end = strchr(version, '-');
	const struct source *about = source_of(s->data, s->v.system, source);
	const char *begin = without_update(s->pool, replace_all(s->pool, "(?i)(?:[.+~](?:fips|esm|local|ppa)\\d*(?:\\.\\d+)*)+$", version, ""));

	if (has(MARK, bytes(end)))
		return !has(systems[s->v.system].mark, bytes(end));
	for (size_t v = 0; about && v < about->n_versions; v++)
		if (same_words(without_update(s->pool, about->versions[v].name), begin))
			return false;
	return (about || starts_with(source, "php")) && has("ubuntu\\d", bytes(end)); /* a package that never had a repair is not in the data */
}

/* Whether something here comes from another release: an exact package that only that one has, an SSH server with a
 * package that the chosen one never had, or a program that names the other system. Then a part of it is a container or
 * another computer, and nobody knows which. */
bool is_mixed(struct state *s)
{
	/* Only where the package writes the name itself: ProFTPD on Ubuntu says "(Debian)". */
#define NAMED(name) "(?:\\n(?i:Server):[^\\r\\n]*|Dovecot |Postfix )\\(" name "(?:/GNU)?\\)|Exim [\\d.]+ " name "|\\nServer: " name " DLNADOC"
#define TOMCAT(name) "<h3>Apache Tomcat/[\\d.]+ \\(" name "\\)</h3></body>"
#define SAMBA(wide) "S\\0a\\0m\\0b\\0a\\0(?: \\0(?:[\\d.]\\0){1,20}-|,\\0 )\\0" wide "\\0"
	static const char *const other[] = {NAMED("Debian"), NAMED("Ubuntu")};
	static const char *const tomcat[] = {TOMCAT("Debian"), TOMCAT("Ubuntu")};
	static const char *const samba[] = {SAMBA("D\\0e\\0b\\0i\\0a\\0n"), SAMBA("U\\0b\\0u\\0n\\0t\\0u")};
	bool debian = s->v.system >= 0 && same_words(systems[s->v.system].family, "Debian");

	for (size_t i = 0; s->v.system >= 0 && i < s->n_seen; i++) {
		if (has(other[debian], s->seen[i].head) || has(tomcat[debian], s->seen[i].text) || (s->seen[i].answer->port == 445 && has(samba[debian], s->seen[i].text)))
			return true;
		for (size_t k = 0; k < s->seen[i].n_shown; k++) {
			const char *source = s->seen[i].shown[k].source, *version = package_name(s->pool, s->seen[i].shown[k].version), *short_form;
			bool mine = false, theirs = false;

			if (!strchr(version, '-'))
				continue;
			short_form = plain(s->pool, version);
			for (int system = 0; system < SYSTEMS; system++) {
				const struct source *about = source_of(s->data, system, source);
				bool here = false;

				for (size_t v = 0; about && v < about->n_versions; v++)
					here = here || same_words(about->versions[v].plain, short_form) || (system == s->v.system && same_words(source, "openssh") && is_own_ssh(s, system, version));
				for (size_t v = 0; about && v < about->n_past; v++)
					here = here || same_words(about->past[v].plain, short_form);
				*(system == s->v.system ? &mine : &theirs) |= here;
			}
			if (strstr(version, systems[s->v.system].backport))
				continue;
			if (has("~bpo\\d", bytes(version)))
				return true;
			if (!mine && !same_words(source, "openssh") && is_foreign(s, source, version))
				return true;
			if (!mine && (theirs || (same_words(source, "openssh") && !has(OTHERS, s->seen[i].text))))
				return true;
		}
	}
	return false;
}

/* Whether there are two programs that have no port in common */
bool are_apart(struct pool *pool, const struct voice *voices, size_t n)
{
	struct program {
		const char *name;
		unsigned char *ports; /* one bit for each */
	} *programs = take(pool, n * sizeof(*programs));
	size_t n_programs = 0;

	for (size_t i = 0; i < n; i++) {
		size_t k = 0;

		while (k < n_programs && !same_words(programs[k].name, voices[i].program))
			k++;
		if (k == n_programs)
			programs[n_programs++] = (struct program){voices[i].program, take(pool, 8192)};
		programs[k].ports[voices[i].port / 8] |= (unsigned char)(1 << voices[i].port % 8);
	}
	for (size_t a = 0; a < n_programs; a++)
		for (size_t b = 0; b < a; b++) {
			bool common = false;

			for (size_t i = 0; i < 8192 && !common; i++)
				common = programs[a].ports[i] & programs[b].ports[i];
			if (!common)
				return true;
		}
	return false;
}
