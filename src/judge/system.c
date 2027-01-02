/* Which release of Ubuntu or Debian the computer has */
#include "judge.h"

#include <string.h>

static void add_voice(struct pool *pool, struct votes *votes, int system, int port,
		      const char *source)
{
	const char *program = family_of(pool, source);
	size_t n = votes->n_voices[system];

	for (size_t i = 0; i < n; i++)
		if (votes->voices[system][i].port == port &&
		    same_words(votes->voices[system][i].program, program))
			return;
	if (!(n & (n - 1))) /* 0 or a power of two: full */
		votes->voices[system] = more(pool, votes->voices[system], n * sizeof(struct voice),
					     (n ? n * 2 : 1) * sizeof(struct voice));
	votes->voices[system][votes->n_voices[system]++] = (struct voice){ port, program };
}

static void add_votes(struct votes *votes, int system, int number)
{
	votes->of[system] += number;
	votes->voted[system] = true;
}

/* A server at port 22 is the computer itself. What stands at other ports can run in a container. */
static bool is_main_ssh(const struct seen *seen, const char *source)
{
	return seen->answer->port == 22 && same_words(source, "openssh") &&
	       !has(OTHERS, seen->text);
}

/* Whether one of these packages has the same name, apart from the number in front */
static bool has_plain(const struct version *versions, size_t n, const char *plain)
{
	for (size_t i = 0; i < n; i++)
		if (same_words(versions[i].plain, plain))
			return true;
	return false;
}

static bool has_upstream(const struct version *versions, size_t n, const char *upstream)
{
	for (size_t i = 0; i < n; i++)
		if (same_words(versions[i].upstream, upstream))
			return true;
	return false;
}

/* A version as it is shown, for one source of one release */
static void vote_for_version(struct state *s, const struct seen *seen, const char *source,
			     const char *version, int system, const struct source *about)
{
	struct votes *votes = &s->votes;
	const char *mine = plain(s->pool, version);
	bool known, past, project;

	if (!about)
		return;
	known = has_plain(about->versions, about->n_versions, mine);
	past = has_plain(about->past, about->n_past, mine);
	project = has_upstream(about->versions, about->n_versions, upstream(s->pool, version));
	if (!strchr(version, '-') || (!known && !past)) {
		if (project)
			add_votes(votes, system, 3);
		return;
	}
	add_votes(votes, system, known ? 100 : 50);
	votes->proof[system] = true;
	if (is_main_ssh(seen, source))
		add_votes(votes, system, 10000);
	if (!is_passed_on(s->pool, seen, source))
		add_voice(s->pool, votes, system, seen->answer->port, source);
	if (!known && project)
		add_votes(votes, system, 3);
}

static void vote_for_dates(struct state *s, const struct seen *seen)
{
	size_t n;
	const struct dated *dates = dated_packages(s, seen, &n);

	for (size_t i = 0; i < n; i++) {
		add_votes(&s->votes, dates[i].system, 50);
		s->votes.dates[dates[i].system] = true;
		add_voice(s->pool, &s->votes, dates[i].system, seen->answer->port, dates[i].source);
	}
}

/* A build number only says which ports belong to the computer: more than one release can have the
 * package. */
static void hear_build(struct state *s, const struct seen *seen, const char *source)
{
	for (int system = 0; system < SYSTEMS; system++) {
		const char *version =
			built_package(s->pool, source_of(s->data, system, source), seen);

		if (version && is_shown(seen, source, upstream(s->pool, version)))
			add_voice(s->pool, &s->votes, system, seen->answer->port, source);
	}
}

static void vote_for_shown(struct state *s, const struct seen *seen, const struct shown *shown)
{
	const char *source = shown->source, *version = package_name(s->pool, shown->version);
	const char *dot = strchr(version, '.'), *end = dot ? strchr(dot + 1, '.') : NULL;
	/* mariadb-10.6 */
	const char *longer = words(s->pool, "%s-%.*s", source,
				   (int)(end ? (size_t)(end - version) : strlen(version)), version);

	for (int system = 0; system < SYSTEMS; system++) {
		vote_for_version(s, seen, source, version, system,
				 source_of(s->data, system, source));
		vote_for_version(s, seen, source, version, system,
				 source_of(s->data, system, longer));
		/* Only the computer itself: a single program can be left from before an upgrade. */
		if (strstr(version, systems[system].backport) && is_main_ssh(seen, source)) {
			add_votes(&s->votes, system, 10000);
			s->votes.proof[system] = true;
		}
	}
}

/* "foreign": something on this computer names a system that the data does not cover */
static void vote_for_names(struct state *s, const struct seen *seen, bool foreign)
{
	for (int system = 0; system < SYSTEMS; system++)
		if (has(systems[system].family, seen->spoken)) {
			add_votes(&s->votes, system, 5);
			s->votes.words[system] = s->votes.words[system] || !foreign;
		}
}

/* The release with the most votes. "torn": exact packages speak for two as much. */
static int most_votes(const struct votes *votes, bool *torn)
{
	int best = -1, exact = 0;
	bool tie = false;

	for (int system = 0; system < SYSTEMS; system++) {
		if (!votes->voted[system])
			continue;
		tie = best >= 0 && (votes->of[system] == votes->of[best] ||
				    (tie && votes->of[system] < votes->of[best]));
		if (best < 0 || votes->of[system] > votes->of[best])
			best = system;
	}
	for (int system = 0; tie && system < SYSTEMS; system++)
		exact += votes->of[system] == votes->of[best] && votes->proof[system];
	*torn = exact > 1;
	return tie ? -1 : best;
}

int which_release(struct state *s)
{
	const struct votes *votes = &s->votes;
	bool foreign = false;
	int best;

	for (size_t i = 0; i < s->n_seen; i++)
		foreign = foreign || has(OTHERS, s->seen[i].text);
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		vote_for_dates(s, seen);
		for (int k = 0; k < 2; k++)
			hear_build(s, seen, build_sources[k]);
		for (size_t k = 0; k < seen->n_shown; k++)
			vote_for_shown(s, seen, &seen->shown[k]);
		vote_for_names(s, seen, foreign);
	}
	best = most_votes(votes, &s->report.torn);
	/* A version alone never tells the release. */
	return best >= 0 && (votes->proof[best] || votes->dates[best] || votes->words[best]) ?
		       best :
		       -1;
}

/* Whether an SSH package belongs to this release, also when somebody changed it:
 * "3ubuntu0.10+Fips1" */
static bool is_own_ssh(struct state *s, int system, const char *version)
{
	const struct source *about = source_of(s->data, system, "openssh");

	if (has(systems[system].ssh, bytes(version)))
		return true;
	for (size_t v = 0; about && v < about->n_versions; v++) {
		const char *begin = without_update(s->pool, about->versions[v].name);

		if (starts_with(version, begin) &&
		    has(systems[system].ssh_end, bytes(version + strlen(begin))))
			return true;
	}
	return false;
}

/* How much an SSH server counts: one that shows only its version, one that names its package, the
 * one at port 22 */
enum weight { VERSION_ONLY, WHOLE_PACKAGE, MAIN_SERVER, WEIGHTS };

/* Whether the release has this version of OpenSSH, in any of its updates */
static bool fits_release(struct state *s, int system, const char *version)
{
	const struct source *about = source_of(s->data, system, "openssh");
	bool whole = strchr(version, '-') != NULL;
	const char *form = whole ? without_update(s->pool, version) : upstream(s->pool, version);

	if (strstr(version, systems[system].backport))
		return true;
	for (size_t i = 0; about && i < about->n_versions; i++)
		if (same_words(whole ? without_update(s->pool, about->versions[i].name) :
				       about->versions[i].upstream,
			       form))
			return true;
	return false;
}

/* Each release has its own version of OpenSSH. Another one means another release, whatever a date
 * or a word says: Debian gives updates for two releases the same date. The server at port 22
 * decides, or else one that names its whole package: another one can run in a container. */
bool confirm_release(struct state *s)
{
	bool fitting[WEIGHTS] = { false }, changed[WEIGHTS] = { false }, other[WEIGHTS] = { false };
	int system = s->report.system;
	bool elsewhere = false; /* an SSH server names a package that this release never had */

	if (system < 0)
		return false;
	for (size_t i = 0; i < s->n_seen; i++)
		for (size_t k = 0; k < s->seen[i].n_shown; k++) {
			const struct shown *shown = &s->seen[i].shown[k];
			const char *version;
			enum weight weight;
			bool whole;

			if (!same_words(shown->source, "openssh") || has(OTHERS, s->seen[i].text))
				continue;
			version = package_name(s->pool, shown->version);
			whole = strchr(version, '-') != NULL;
			weight = s->seen[i].answer->port == 22 ? MAIN_SERVER :
				 whole			       ? WHOLE_PACKAGE :
								 VERSION_ONLY;
			if (fits_release(s, system, version)) {
				fitting[weight] = true;
			} else if (whole && is_own_ssh(s, system, version)) {
				changed[weight] = true;
			} else {
				other[weight] = true;
				elsewhere = elsewhere || whole;
			}
		}
	for (int weight = MAIN_SERVER; weight >= VERSION_ONLY; weight--) {
		if (other[weight]) {
			s->report.system = -1;
			/* Two exact packages that do not belong together. A server built at home
			 * names none. */
			s->report.torn = elsewhere &&
					 (fitting[WHOLE_PACKAGE] || fitting[MAIN_SERVER] ||
					  s->votes.proof[system]);
			return false;
		}
		/* by Ubuntu Pro or by hand: the release is known, but not what else was changed */
		if (changed[weight])
			return false;
		if (fitting[weight])
			return true;
	}
	return false;
}

/* Whether a package can be an update of one that this release has. Ubuntu leaves out what it added
 * to build a package again, and one that it had not changed gets "ubuntu0": -2build1 ->
 * -2ubuntu0.1. "begin": without the number of its update */
static bool can_follow(struct state *s, const char *known, const char *begin)
{
	const char *base = replace_all(s->pool, "build[\\d.]+$", plain(s->pool, known), "");

	if (same_words(without_update(s->pool, base), begin))
		return true;
	return same_words(systems[s->report.system].family, "Ubuntu") &&
	       same_words(words(s->pool, "%subuntu0", base), begin);
}

/* Whether a package other than OpenSSH was made for another release. One that is not known can also
 * come from the project itself: only a name tells, or "ubuntu" in a version that this release never
 * had. */
static bool is_foreign(struct state *s, const char *source, const char *version)
{
	const char *end = strchr(version, '-');
	const struct source *about = source_of(s->data, s->report.system, source);
	const char *begin = without_update(
		s->pool,
		replace_all(s->pool, "(?i)(?:[.+~](?:fips|esm|local|ppa)\\d*(?:\\.\\d+)*)+$",
			    version, ""));

	if (has(MARK, bytes(end)))
		return !has(systems[s->report.system].mark, bytes(end));
	for (size_t v = 0; about && v < about->n_versions; v++)
		if (can_follow(s, about->versions[v].name, begin))
			return false;
	/* a package that never had a repair is not in the data */
	return (about || starts_with(source, "php")) && has("ubuntu\\d", bytes(end));
}

/* Whether a service names the other family. Only where the package writes the name itself: ProFTPD
 * on Ubuntu says "(Debian)". */
static bool names_other_family(const struct seen *seen, bool debian)
{
#define NAMED(name)                                               \
	"(?:\\n(?i:Server):[^\\r\\n]*|Dovecot |Postfix )\\(" name \
	"(?:/GNU)?\\)|Exim [\\d.]+ " name "|\\nServer: " name " DLNADOC"
#define TOMCAT(name) "<h3>Apache Tomcat/[\\d.]+ \\(" name "\\)</h3></body>"
#define SAMBA(wide) "S\\0a\\0m\\0b\\0a\\0(?: \\0(?:[\\d.]\\0){1,20}-|,\\0 )\\0" wide "\\0"
	static const char *const other[] = { NAMED("Debian"), NAMED("Ubuntu") };
	static const char *const tomcat[] = { TOMCAT("Debian"), TOMCAT("Ubuntu") };
	static const char *const samba[] = { SAMBA("D\\0e\\0b\\0i\\0a\\0n"),
					     SAMBA("U\\0b\\0u\\0n\\0t\\0u") };

	return has(other[debian], seen->head) || has(tomcat[debian], seen->text) ||
	       (seen->answer->port == 445 && has(samba[debian], seen->text));
}

/* Whether this release has or had the package */
static bool had_package(struct state *s, int system, const char *source, const char *version)
{
	const struct source *about = source_of(s->data, system, source);
	const char *mine = plain(s->pool, version);

	if (!about)
		return false;
	if (has_plain(about->versions, about->n_versions, mine) ||
	    has_plain(about->past, about->n_past, mine))
		return true;
	return system == s->report.system && about->n_versions && same_words(source, "openssh") &&
	       is_own_ssh(s, system, version);
}

/* Whether the answer shows a package of another release */
static bool shows_other_release(struct state *s, const struct seen *seen, const struct shown *shown)
{
	const char *version = package_name(s->pool, shown->version);
	bool ssh = same_words(shown->source, "openssh");

	if (!strchr(version, '-') || strstr(version, systems[s->report.system].backport))
		return false;
	if (has("~bpo\\d", bytes(version)))
		return true;
	if (had_package(s, s->report.system, shown->source, version))
		return false;
	for (int system = 0; system < SYSTEMS; system++)
		if (had_package(s, system, shown->source, version))
			return true;
	return ssh ? !has(OTHERS, seen->text) : is_foreign(s, shown->source, version);
}

/* Whether something here comes from another release: an exact package that only that one has, an
 * SSH server with a package that the chosen one never had, or a program that names the other
 * system. Then a part of it is a container or another computer, and nobody knows which. */
bool is_mixed(struct state *s)
{
	if (s->report.system < 0)
		return false;
	for (size_t i = 0; i < s->n_seen; i++) {
		if (names_other_family(&s->seen[i],
				       same_words(systems[s->report.system].family, "Debian")))
			return true;
		for (size_t k = 0; k < s->seen[i].n_shown; k++)
			if (shows_other_release(s, &s->seen[i], &s->seen[i].shown[k]))
				return true;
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
			programs[n_programs++] =
				(struct program){ voices[i].program, take(pool, 8192) };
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
