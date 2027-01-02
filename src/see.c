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
#include "rules.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DAY 86400
#define SLACK (7 * DAY) /* between two packages, half of it for each. Updates come in parts to some computers, and not every computer asks each day */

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

struct state {
	struct pool *pool;
	const struct data *data;
	struct seen *seen;
	size_t n_seen;
	struct verdict v;
	size_t room;
};

/* ---- small things ---- */

static bool same_words(const char *a, const char *b)
{
	return !strcmp(a, b);
}

static bool in_list(const struct list *list, const char *word)
{
	for (size_t i = 0; i < list->n; i++)
		if (same_words(list->in[i], word))
			return true;
	return false;
}

static void add(struct pool *pool, struct list *list, const char *word)
{
	if (in_list(list, word))
		return;
	if (!(list->n & (list->n - 1))) /* grows when it is full: at 0, 1, 2, 4, 8 ... */
		list->in = more(pool, list->in, list->n * sizeof(*list->in), (list->n ? list->n * 2 : 1) * sizeof(*list->in));
	list->in[list->n++] = word;
}

int plain_port(int port)
{
	int other = same_server(port);

	return other ? other : port == 636 ? 389 : port;
}

static bool on_port(const int *ports, size_t n, int port)
{
	for (size_t i = 0; i < n && ports[i]; i++)
		if (ports[i] == port)
			return true;
	return false;
}

/* tomcat9 -> tomcat */
static const char *family(struct pool *pool, const char *source)
{
	size_t n = strlen(source);

	while (n && (isdigit((unsigned char)source[n - 1]) || source[n - 1] == '-' || source[n - 1] == '.'))
		n--;
	return copy(pool, source, n).p;
}

/* 2.4.1op1 starts with 2.4, and 2.41 does not */
static bool is_start(const char *version, const char *start)
{
	size_t n = strlen(start);

	return !strncmp(version, start, n) && !isdigit((unsigned char)version[n]);
}

static const char *replace(struct pool *pool, const char *pattern, const char *from, const char *with)
{
	struct bytes in = bytes(from);
	struct match match;
	size_t at = 0;
	struct text out = {.pool = pool};

	while (find(pattern, in, at, &match)) {
		put(&out, in.p + at, match.from[0] - at);
		if (match.has[1]) /* this part stays */
			put(&out, in.p + match.from[1], match.to[1] - match.from[1]);
		put_words(&out, with);
		at = match.to[0];
		if (match.to[0] == match.from[0])
			break;
	}
	put(&out, in.p + at, in.n - at);
	return done(&out).p;
}

/* Turns the shown text into the way packages are named: "8.9p1 Ubuntu-3ubuntu0.1" -> 8.9p1-3ubuntu0.1 */
static const char *package(struct pool *pool, const char *version)
{
	version = replace(pool, "(-[^-]+)\\+b\\d+$", version, ""); /* built again from the same source */
	version = replace(pool, " (?:Ubuntu|Debian)-|-MariaDB-", version, "-");
	version = replace(pool, "-(?:Ubuntu|Debian)$", version, "");
	return replace(pool, "^10\\.0p2(?=-|$)", version, "10.0p1"); /* Debian names the package of OpenSSH 10.0p2 10.0p1 */
}

/* The package without the number of its update: 9.2p1-2+deb12u3 -> 9.2p1-2, 8.9p1-3ubuntu0.6 -> 8.9p1-3ubuntu0 */
static const char *stem(struct pool *pool, const char *version)
{
	return replace(pool, "\\+deb\\d+u\\d+$|(?<=ubuntu\\d)\\.\\d+$|(?<=ubuntu\\d\\d)\\.\\d+$", plain(pool, version), "");
}

static const int64_t *day_of(const struct day *days, size_t n, const char *version)
{
	for (size_t i = 0; i < n; i++)
		if (same_words(days[i].version, version))
			return &days[i].time;
	return NULL;
}

static const char *page_of(const char *source)
{
	for (size_t i = 0; i < n_pages; i++)
		if (same_words(pages[i].source, source))
			return pages[i].pattern;
	return NULL;
}

/* All packages that the data names for this source */
static bool is_known(const struct source *about, const char *version)
{
	for (size_t i = 0; i < about->n_versions; i++)
		if (same_words(about->versions[i].name, version))
			return true;
	for (size_t i = 0; i < about->n_past; i++)
		if (same_words(about->past[i].name, version))
			return true;
	return false;
}

/* ---- one answer ---- */

/* What the server itself says: of a web page only the head, for a page can be about anything. */
static struct bytes spoken(struct pool *pool, const struct answer *answer, const struct bytes *parts, size_t n)
{
	bool web = starts_with(answer->question, "http"), page = false, xml = false;
	struct text out = {.pool = pool};

	for (size_t i = 0; i < n; i++) {
		page = page || has("\\A\\s*(?:HTTP/|<)", parts[i]);
		xml = xml || (parts[i].n >= 5 && !memcmp(parts[i].p, "<?xml", 5));
	}
	web = web || (page && !xml);
	for (size_t i = 0; i < n; i++) {
		struct bytes part = parts[i];
		struct match match;

		if (i)
			put(&out, "\n", 1);
		if (web) { /* without a status line there is no head */
			if (part.n < 5 || memcmp(part.p, "HTTP/", 5))
				continue;
			if (find("\\r?\\n\\r?\\n", part, 0, &match))
				part.n = match.from[0];
		}
		put(&out, part.p, part.n);
	}
	return done(&out);
}

/* The answer without what no rule reads. A server can send anything, and a long answer costs time. */
static void shorter(struct pool *pool, struct seen *seen)
{
	const struct answer *answer = seen->answer;
	size_t limit = answer->n ? 65536 / answer->n : 0;

	seen->parts = take(pool, answer->n * sizeof(*seen->parts));
	seen->n_parts = answer->n;
	if (answer->n && same_words(answer->question, "http /metrics") && answer->parts[0].n > 3000) {
		/* Of a long list only the lines about the system and the program. A border between two parts can stand in a line. */
		struct bytes data = answer->parts[0];
		struct text out = {.pool = pool}, lines = {.pool = pool};
		struct match match;
		size_t head = find("\\r\\n\\r\\n", data, 0, &match) ? match.from[0] + 40 : 39, at = 0;
		struct bytes joined;

		head = head < 2000 ? 2000 : head;
		head = head > 3 * (limit / 4) ? 3 * (limit / 4) : head;
		put(&out, data.p, head < data.n ? head : data.n);
		for (int i = 0; i < 4 && find("\\n(?:node_uname_info|node_exporter_build_info)\\{[^}]{1,2000}\\}[^\\n]{0,99}", data, at, &match); i++) {
			put(&lines, data.p + match.from[0], match.to[0] - match.from[0]);
			at = match.to[0];
		}
		joined = done(&lines);
		for (at = 0; find("\\r\\n[0-9a-fA-F]{1,8}\\r\\n", joined, at, &match); at = match.to[0])
			put(&out, joined.p + at, match.from[0] - at);
		put(&out, joined.p + at, joined.n - at);
		put(&out, "\n", 1);
		seen->parts[0] = done(&out);
		seen->n_parts = 1;
		return;
	}
	for (size_t i = 0; i < answer->n; i++) {
		size_t most = 3 * (limit / 3);

		seen->parts[i] = copy(pool, answer->parts[i].p, answer->parts[i].n < most ? answer->parts[i].n : most);
	}
}

static void show(struct pool *pool, struct seen *seen, const char *source, const char *version)
{
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, source))
			return;
	seen->shown = more(pool, seen->shown, seen->n_shown * sizeof(*seen->shown), (seen->n_shown + 1) * sizeof(*seen->shown));
	seen->shown[seen->n_shown++] = (struct shown){source, version};
}

/* Puts the numbers of the version into the name: mysql-{0}.{1} */
static const char *named(struct pool *pool, const char *source, const char *version)
{
	struct text out = {.pool = pool};
	char number[2][24] = {"", ""};
	int n = 0;

	for (const char *p = version; *p && n < 2; n++) {
		size_t k = 0;

		while (*p && !isdigit((unsigned char)*p))
			p++;
		while (isdigit((unsigned char)*p)) {
			if (k < sizeof(number[0]) - 1)
				number[n][k++] = *p;
			p++;
		}
		number[n][k] = 0;
	}
	for (; *source; source++) {
		if (source[0] == '{' && (source[1] == '0' || source[1] == '1') && source[2] == '}') {
			put_words(&out, number[source[1] - '0']);
			source += 2;
		} else {
			put(&out, source, 1);
		}
	}
	return done(&out).p;
}

/* The programs and their versions as one answer shows them */
static void read_shown(struct pool *pool, struct seen *seen)
{
	const struct answer *answer = seen->answer;
	int port = plain_port(answer->port);
	struct match match;

	for (size_t i = 0; i < n_rules; i++) {
		const struct rule *rule = &rules[i];
		const char *page = page_of(rule->source);
		struct bytes in = rule->ports[0] || (page && has(page, seen->text)) ? seen->text : seen->head;

		if (rule->ports[0] ? !on_port(rule->ports, 6, port) : answer->udp)
			continue;
		if (find(rule->pattern, in, 0, &match) && match.to[1] - match.from[1] < 200) { /* no real version is longer */
			const char *version = group(pool, in, &match, 1);

			show(pool, seen, named(pool, rule->source, version), version);
		}
	}
	if (answer->port == 64738 && find(MUMBLE, seen->text, 0, &match)) {
		struct text out = {.pool = pool};

		for (int i = 1; i <= 3; i++) {
			unsigned char c = (unsigned char)seen->text.p[match.from[i]];

			if (c != 255)
				put_words(&out, words(pool, i > 1 ? ".%d" : "%d", c));
		}
		show(pool, seen, "mumble", done(&out).p);
	}
	if (answer->port == 445 && find("S\\0a\\0m\\0b\\0a\\0 \\0((?:[\\w.+~:-]\\0)+)", seen->text, 0, &match)) {
		struct text out = {.pool = pool};

		for (size_t i = match.from[1]; i < match.to[1]; i += 2)
			put(&out, seen->text.p + i, 1);
		/* "4.22.8-Debian-4.22.8+dfsg-0+deb13u1": Debian 13 puts its package behind the version */
		show(pool, seen, "samba", replace(pool, "^[\\d.]+-(?:Debian|Ubuntu)-(?=\\d)|-(?:Debian|Ubuntu)$", done(&out).p, ""));
	}
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, "mariadb")) {
			seen->shown[0] = seen->shown[i];
			seen->n_shown = 1;
		}
}

/* A web server can send a page in pieces with the size between them, and a version can stand on both sides. */
static struct bytes without_marks(struct pool *pool, struct bytes from)
{
	struct text out = {.pool = pool};
	struct match match;
	size_t at = 0;

	if (!has("(?i)\\nTransfer-Encoding: *chunked", from))
		return from;
	while (find("(?<=[\\w.+~-])\\r\\n[0-9a-fA-F]{1,8}\\r\\n(?=[\\w.+~-])", from, at, &match)) {
		put(&out, from.p + at, match.from[0] - at);
		at = match.to[0];
	}
	put(&out, from.p + at, from.n - at);
	return done(&out);
}

static struct seen *read_answers(struct pool *pool, struct answer *answers, size_t n, size_t *n_seen)
{
	struct seen *out = take(pool, n * sizeof(*out));

	*n_seen = 0;
	for (size_t i = 0; i < n; i++) {
		struct seen *seen = &out[*n_seen];
		struct text text = {.pool = pool}, head = {.pool = pool};
		bool any = false;

		if (answers[i].error)
			continue;
		*seen = (struct seen){.answer = &answers[i]};
		shorter(pool, seen);
		for (size_t k = 0; k < seen->n_parts; k++) {
			any = any || seen->parts[k].n;
			put(&text, "\n", 1);
			put(&text, seen->parts[k].p, seen->parts[k].n);
		}
		if (!any && !(seen->n_parts && answers[i].has_closed)) /* a closed door is an answer too */
			continue;
		if (!seen->n_parts)
			put(&text, "\n", 1);
		seen->text = without_marks(pool, done(&text));
		seen->spoken = spoken(pool, &answers[i], seen->parts, seen->n_parts);
		put(&head, "\n", 1);
		put(&head, seen->spoken.p, seen->spoken.n);
		seen->head = done(&head);
		read_shown(pool, seen);
		(*n_seen)++;
	}
	return out;
}

/* ---- what one version misses ---- */

/* Ubuntu Pro has some fixes earlier, in packages with ~esm in their version. */
static bool misses(const struct fix *fix, const char *version)
{
	return older(version, fix->version) && !(strstr(version, "~esm") && fix->pro && !older(version, fix->pro));
}

/* Each fix that all of these packages miss gets "all", each that some of them miss gets MAYBE. */
static void weigh(struct said *said, const struct list *same, int all)
{
	for (size_t i = 0; i < said->about->n_fixes; i++) {
		size_t missing = 0;

		for (size_t k = 0; k < same->n; k++)
			missing += misses(&said->about->fixes[i], same->in[k]);
		said->level[i] = (unsigned char)(same->n && missing == same->n ? all : missing ? MAYBE : 0);
	}
}

static void lower(struct said *said, int from, int to)
{
	for (size_t i = 0; said->about && i < said->about->n_fixes; i++)
		if (said->level[i] >= from)
			said->level[i] = (unsigned char)to;
}

/* The program may come from elsewhere (a container, another repository), also where it names the system. */
static void cautious(struct said *said)
{
	lower(said, CERTAIN, LIKELY);
}

static void set_about(struct pool *pool, struct said *said, struct source *about)
{
	said->about = about;
	said->level = take(pool, about->n_fixes + 1);
	said->guess = take(pool, about->n_fixes + 1);
}

/* "others": more versions of the project that are possible */
static struct said judge(struct pool *pool, const struct data *data, int system, const char *source, const char *version, const char *const *others, size_t n_others)
{
	struct said out = {.source = source, .version = version, .system = system, .kind = UPSTREAM};
	struct source *about = source_of(data, system, source);
	const char *mine = plain(pool, version);
	struct list same = {0};
	bool is_package = strchr(version, '-') != NULL;

	if (!about && system >= 0) {
		const char *dot = strchr(version, '.'), *end = dot ? strchr(dot + 1, '.') : NULL;

		about = source_of(data, system, words(pool, "%s-%.*s", source, (int)(end ? (size_t)(end - version) : strlen(version)), version));
	}
	if (!about) { /* No fix is known for any version of it, so nothing tells whether the package is of the distribution. */
		out.kind = is_package ? UNLISTED : UPSTREAM;
		out.unknown = true;
		return out;
	}
	set_about(pool, &out, about);
	for (size_t i = 0; i < about->n_versions; i++)
		if (same_words(about->versions[i].plain, mine))
			add(pool, &same, about->versions[i].name);
	if (!same.n)
		for (size_t i = 0; i < about->n_past; i++)
			if (same_words(about->past[i].plain, mine))
				add(pool, &same, about->past[i].name);
	if (same.n) {
		out.kind = EXACT;
	} else if (is_package) {
		out.kind = FOREIGN;
	} else {
		for (int past = 0; past < 2; past++) {
			const struct version *from = past ? about->past : about->versions;

			for (size_t i = 0; i < (past ? about->n_past : about->n_versions); i++) {
				bool fits = is_start(from[i].upstream, version);

				for (size_t k = 0; k < n_others; k++)
					fits = fits || same_words(from[i].upstream, others[k]);
				if (fits)
					add(pool, &same, from[i].name);
			}
		}
	}
	if (!same.n) {
		out.unknown = true;
		return out;
	}
	out.has_group = true;
	add(pool, &out.group, version);
	for (size_t i = 0; i < n_others; i++)
		add(pool, &out.group, others[i]);
	for (size_t i = 0; i < same.n; i++)
		add(pool, &out.group, same.in[i]);
	weigh(&out, &same, CERTAIN);
	return out;
}

/* The known packages of the release within the limits are possible. Lists of security updates do not name all others. */
static bool release(struct pool *pool, struct source *about, const char *least, const char *below, struct said *out)
{
	struct list all = {0}, same = {0};

	for (size_t i = 0; i < about->n_versions; i++)
		add(pool, &all, about->versions[i].name);
	for (size_t i = 0; i < about->n_past; i++)
		add(pool, &all, about->past[i].name);
	/* Ordinary updates are not in the lists of security updates, so each version that brings a fix counts too, unless it is older than the release. */
	for (size_t i = 0; i < about->n_fixes; i++)
		for (size_t k = 0; k < about->n_versions; k++)
			if (older(about->versions[k].name, about->fixes[i].version)) {
				add(pool, &all, about->fixes[i].version);
				break;
			}
	for (size_t i = 0; i < all.n; i++) {
		const char *short_form = upstream(pool, all.in[i]);

		if ((!least || !older(short_form, least)) && (!below || older(short_form, below)))
			add(pool, &same, all.in[i]);
	}
	if (!same.n)
		return false;
	*out = (struct said){.source = about->name, .version = "", .system = about->system, .kind = RELEASE, .group = same, .has_group = true, .least = least, .below = below, .has_limits = true};
	set_about(pool, out, about);
	weigh(out, &same, LIKELY);
	return true;
}

/* ---- files with the date of a package, and build numbers ---- */

struct dated {
	int system;
	const char *source, *version;
};

static bool read_date(struct bytes from, int64_t *out)
{
	static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	struct match match;
	char date[40];
	struct tm tm = {0};
	const char *month;

	if (!find("\\A(?:\\w{3}, )?(\\d{1,2}) (\\w{3}) (\\d{4}) (\\d\\d):(\\d\\d):(\\d\\d) (?:GMT|UTC|[+-]0000)", from, 0, &match))
		return false;
	memcpy(date, from.p + match.from[2], 3);
	date[3] = 0;
	month = strstr(months, date);
	if (!month || (month - months) % 3)
		return false;
	tm.tm_mday = atoi(from.p + match.from[1]);
	tm.tm_mon = (int)(month - months) / 3;
	tm.tm_year = atoi(from.p + match.from[3]) - 1900;
	tm.tm_hour = atoi(from.p + match.from[4]);
	tm.tm_min = atoi(from.p + match.from[5]);
	tm.tm_sec = atoi(from.p + match.from[6]);
	*out = timegm(&tm);
	return true;
}

static int by_time(const void *a, const void *b)
{
	int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;

	return x < y ? -1 : x > y;
}

/* The dates of files (Last-Modified) that are the date of a package, newest last */
static struct dated *dated(const struct state *s, const struct seen *seen, size_t *n)
{
	struct bytes text = seen->spoken;
	struct match match;
	int64_t stamps[10];
	struct dated *out = NULL;
	struct list dates = {0};
	char *server = NULL;
	size_t n_stamps = 0;

	*n = 0;
	if (has(CACHE, text))
		return NULL; /* the file may come from another computer */
	for (size_t at = 0; dates.n < 10 && find("Last-Modified: ([^\\r\\n]{1,99})", text, at, &match); at = match.to[0])
		add(s->pool, &dates, group(s->pool, text, &match, 1));
	if (!dates.n || dates.n >= 10)
		return NULL;
	for (size_t i = 0; i < dates.n; i++) {
		int64_t stamp;
		bool twice = false;

		if (!read_date(bytes(dates.in[i]), &stamp))
			continue;
		for (size_t k = 0; k < n_stamps; k++)
			twice = twice || stamps[k] == stamp;
		if (!twice)
			stamps[n_stamps++] = stamp;
	}
	qsort(stamps, n_stamps, sizeof(*stamps), by_time);
	if (find("\\nServer: ([A-Za-z]+)", text, 0, &match)) {
		server = group(s->pool, text, &match, 1);
		for (char *p = server; *p; p++)
			*p = (char)tolower((unsigned char)*p);
	}
	for (size_t i = 0; i < n_stamps; i++)
		for (int system = 0; system < SYSTEMS; system++)
			for (size_t k = 0; k < s->data->n_sources[system]; k++) {
				const struct source *about = &s->data->sources[system][k];

				for (size_t d = 0; d < about->n_dates; d++)
					if (about->dates[d].time == stamps[i] && (!server || strstr(about->name, server))) {
						out = more(s->pool, out, *n * sizeof(*out), (*n + 1) * sizeof(*out));
						out[(*n)++] = (struct dated){system, about->name, about->dates[d].version};
					}
			}
	return out;
}

/* The package of Redis or Valkey that was built with the number in the answer, or NULL */
static const char *built(struct pool *pool, const struct source *about, const struct seen *seen)
{
	struct match match;

	if (about && about->n_built && find("\\nredis_build_id:([0-9a-f]{8,16})\\r", seen->text, 0, &match)) {
		const char *number = group(pool, seen->text, &match, 1);

		for (size_t i = 0; i < about->n_built; i++)
			if (same_words(about->built[i].version, number))
				return about->builds[i];
	}
	return NULL;
}

static bool is_shown(const struct seen *seen, const char *source, const char *version)
{
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, source) && same_words(seen->shown[i].version, version))
			return true;
	return false;
}

/* Whether the answer shows that it can be passed on from another computer */
static bool through(struct pool *pool, const struct seen *seen, const char *source)
{
	if (starts_with(seen->head.p, "\nSIP/"))
		return false; /* an answer about telephony repeats the "Via" of the question */
	return has(CACHE, seen->head) || (same_words(family(pool, source), "php") && has("(?i)\\nServer: (?!Apache)", seen->head));
}

/* ---- the whole computer ---- */

static struct said *said_of(struct state *s, int port, const char *source)
{
	for (size_t i = 0; i < s->v.n; i++)
		if (s->v.said[i].port == port && same_words(s->v.said[i].source, source))
			return &s->v.said[i];
	return NULL;
}

/* Takes the place of what was said before about the same program at the same port */
static void say(struct state *s, int port, bool udp, const char *source, struct said said)
{
	struct said *old = said_of(s, port, source);

	said.port = port;
	said.source = source;
	said.udp = udp && !(old && !old->udp);
	if (!old) {
		if (s->v.n == s->room) {
			size_t room = s->room ? s->room * 2 : 16;

			s->v.said = more(s->pool, s->v.said, s->v.n * sizeof(said), room * sizeof(said));
			s->room = room;
		}
		old = &s->v.said[s->v.n++];
	}
	*old = said;
}

static bool has_family(struct state *s, int port, const char *name)
{
	for (size_t i = 0; i < s->v.n; i++)
		if (s->v.said[i].port == port && same_words(family(s->pool, s->v.said[i].source), name))
			return true;
	return false;
}

static bool in_ports(const int *ports, size_t n, int port)
{
	for (size_t i = 0; i < n; i++)
		if (ports[i] == port)
			return true;
	return false;
}

/* The ports where Tomcat itself answers. It takes the oldest form of a question, without a version, and most servers
 * that could stand before it do not. An nginx that was told to hide its name does, and nothing shows that. */
static int *direct(struct state *s, size_t *n)
{
	int *out = take(s->pool, (s->n_seen + 1) * sizeof(*out));
	size_t kept = 0;

	*n = 0;
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		if (same_words(seen->answer->question, "short") && seen->n_parts && has("\\A(?i)<!doctype html.*?HTTP Status 4", seen->parts[0]) && !in_ports(out, *n, seen->answer->port))
			out[(*n)++] = seen->answer->port;
	}
	for (size_t i = 0; i < *n; i++) {
		bool passed = false;

		for (size_t k = 0; k < s->n_seen; k++)
			passed = passed || (s->seen[k].answer->port == out[i] && has(PASSED, s->seen[k].head));
		if (!passed)
			out[kept++] = out[i];
	}
	*n = kept;
	return out;
}

/* Ports of an Apache with PHP that no page shows. The packages of PHP forbid names that end in .phps, whether the file is
 * there or not. They also give it the names that end in .phar: inside Apache it says that such a file is not there, where
 * Apache itself answers OPTIONS for any name, and for PHP-FPM the list of what is allowed is empty. */
static bool is_behind(struct state *s, int port)
{
	int forbidden = 0, missing = 0;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		struct match match;
		struct bytes part[2];
		bool apache = true;

		if (seen->answer->port != port)
			continue;
		if (has("\\nServer: Apache", seen->spoken) && find("\\A\\nHTTP/1\\.\\d (\\d+)", seen->text, 0, &match)) {
			int status = atoi(seen->text.p + match.from[1]);

			if (same_words(seen->answer->question, "http /lab.phps"))
				forbidden = status == 403;
			if (same_words(seen->answer->question, "http /lab-not-there"))
				missing = status == 404;
		}
		if (!same_words(seen->answer->question, "allowed") || seen->n_parts != 2)
			continue;
		for (int k = 0; k < 2; k++) {
			struct text head = {.pool = s->pool};
			size_t n = find("\\r?\\n\\r?\\n", seen->parts[k], 0, &match) ? match.from[0] : seen->parts[k].n;

			put(&head, seen->parts[k].p, n);
			put(&head, "\r", 1);
			part[k] = done(&head);
			apache = apache && has("\\nServer: Apache", part[k]);
		}
		if (apache && has("\\AHTTP/1\\.1 200 .*?\\nAllow: [A-Z]", part[0]) && has("\\AHTTP/1\\.1 (?:404 |200 .*?\\nAllow: *\\r)", part[1]))
			return true;
	}
	return forbidden && missing;
}

/* A program that shows only what it is */
static void hinted(struct state *s, const struct seen *seen, const int *own, size_t n_own)
{
	const struct answer *answer = seen->answer;
	struct list found = {0};
	int system = s->v.system;

	for (size_t i = 0; i < n_hints; i++) {
		const struct hint *hint = &hints[i];
		struct bytes in = seen->text;

		if (in_list(&found, hint->source) || (hint->ports[0] ? !on_port(hint->ports, 6, plain_port(answer->port)) : answer->udp))
			continue;
		if (!hint->ports[0] && strstr(hint->pattern, "Server")) {
			struct text head = {.pool = s->pool};

			put(&head, seen->spoken.p, seen->spoken.n);
			put(&head, "\r", 1);
			in = done(&head);
		}
		if (!has(hint->pattern, in))
			continue;
		add(s->pool, &found, hint->source);
		for (size_t k = 0; k < s->data->n_sources[system]; k++) {
			struct source *about = &s->data->sources[system][k];
			struct said said;

			if (!same_words(about->name, hint->source) && !(same_words(hint->source, "postgresql") && same_words(family(s->pool, about->name), "postgresql")))
				continue;
			if (starts_with(about->name, "tomcat") && !in_ports(own, n_own, answer->port))
				continue;
			if (!has_family(s, answer->port, family(s->pool, about->name)) && release(s->pool, about, hint->least, hint->below, &said))
				say(s, answer->port, answer->udp, about->name, said);
		}
	}
}

/* Whether the list for the key exchange is whole: the one of the host keys follows it. */
static bool offered(struct bytes text)
{
	struct match match;

	return find("diffie-hellman|mlkem", text, 0, &match) && find("rsa-sha2|ssh-ed25519|ecdsa-sha2", text, match.to[0], NULL);
}

/* A server without the fix of CVE-2023-48795 does not offer "kex-strict": this parts the packages of one version of OpenSSH. */
static void terrapin(struct state *s)
{
	struct source *about = source_of(s->data, s->v.system, "openssh");
	const char *fix = NULL;

	for (size_t i = 0; about && i < about->n_fixes; i++)
		if (same_words(about->fixes[i].cve, "CVE-2023-48795"))
			fix = about->fixes[i].version;
	for (size_t i = 0; fix && i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		struct said *said = said_of(s, seen->answer->port, "openssh");
		struct list same = {0}, group = {0};
		bool strict;

		if (!said || said->kind != UPSTREAM || !said->has_group || !same_words(seen->answer->question, "key exchange") || !offered(seen->text))
			continue;
		strict = has("kex-strict-s", seen->text);
		for (size_t k = 0; k < said->group.n; k++)
			if (is_known(about, said->group.in[k]) && older(said->group.in[k], fix) != strict)
				add(s->pool, &same, said->group.in[k]);
		if (!same.n)
			continue;
		add(s->pool, &group, said->version);
		for (size_t k = 0; k < same.n; k++)
			add(s->pool, &group, same.in[k]);
		said->how = "key exchange";
		said->group = group;
		weigh(said, &same, LIKELY);
	}
}

/* Takes away the packages that answer in another way than this server did. */
static void marked(struct state *s)
{
	for (size_t m = 0; m < n_marks; m++) {
		const struct mark *mark = &marks[m];
		const struct border *border = &mark->where[s->v.system];
		bool sure = mark->sure;

		for (size_t i = 0; border->last && i < s->n_seen; i++) {
			const struct seen *seen = &s->seen[i];
			const struct answer *answer = seen->answer;
			/* RabbitMQ has its web pages at a port of their own, Kerberos its administration */
			struct said *said = said_of(s, answer->port == 15672 ? 5672 : answer->port == 749 ? 88 : answer->port, mark->source);
			const struct list *from;
			struct list same = {0};
			struct bytes part;
			bool before, after;

			if (!same_words(answer->question, mark->question) || !said || !said->about || (said->kind != RELEASE && said->kind != UPSTREAM) || !said->group.n)
				continue;
			if (mark->number == ALL_ANSWERS)
				part = seen->text;
			else if (mark->number == HUNG_UP)
				part = !answer->has_closed || answer->closed < 0 ? BYTES("") : answer->closed ? BYTES("closed") : BYTES("open");
			else if ((size_t)mark->number < seen->n_parts)
				part = seen->parts[mark->number];
			else
				continue;
			if ((!part.n && !(answer->has_closed && !answer->closed)) || !has(mark->whole, seen->text))
				continue;
			before = has(mark->old, part);
			after = has(mark->new, part);
			if (same_words(mark->source, "dovecot")) {
				/* From elsewhere or with another greeting. The package of Debian 13 does not name it, so there it is never
				 * sure. A container of another release of the same system looks the same. */
				const char *name = same_words(system_kin[s->v.system], "ubuntu") ? "Dovecot \\(Ubuntu\\)" : "Dovecot \\(Debian\\)";
				bool named = false;

				for (size_t k = 0; k < s->n_seen; k++)
					named = named || (s->seen[k].answer->port == answer->port && has(name, s->seen[k].text));
				sure = sure && named;
			}
			if (same_words(mark->source, "nginx") && has(CACHE, seen->text))
				continue; /* the answer can be an old one of a program in front */
			if (same_words(mark->source, "varnish") && answer->port != 6081)
				sure = false; /* where others can stand before it, they can repair a broken question */
			from = !sure && said->has_weak ? &said->weak : &said->group;
			for (size_t k = 0; k < from->n; k++) {
				const char *version = from->in[k];
				bool known = is_known(said->about, version);

				for (size_t f = 0; !known && f < said->about->n_fixes; f++)
					known = same_words(said->about->fixes[f].version, version);
				if (known && (before ? older(version, border->first) : older(border->last, version)))
					add(s->pool, &same, version);
			}
			if (before == after || !same.n)
				continue;
			if (!sure) {
				said->weak = same;
				said->has_weak = true;
				continue;
			}
			said->how = "mark";
			said->group = same;
			weigh(said, &same, LIKELY);
		}
	}
}

/* The library that a service uses for TLS, at port 0. Only services that name this release, or whose exact package is
 * known, count, for a container has its own library; one of the same release looks the same. A service that was not
 * started again still has the old one, so the newest answer counts: this is what runs, not what is installed. */
static void find_libraries(struct state *s)
{
	struct list kept = {0};
	struct said whole;
	struct source *about = source_of(s->data, s->v.system, "openssl");
	int system = s->v.system;

	if (!about || !release(s->pool, about, NULL, NULL, &whole))
		return;
	for (size_t l = 0; l < n_libraries; l++) {
		const struct library *library = &libraries[l];
		const struct border *border = &library->where[system];
		const struct list *known = kept.n ? &kept : &whole.group;
		struct list same = {0};
		bool old = false, new = false;

		for (size_t i = 0; border->last && i < s->n_seen; i++) {
			const struct seen *seen = &s->seen[i];
			bool exact = false, mine = false, named = false, doubt = false, cached = false;

			if (!same_words(seen->answer->question, library->question) || !seen->n_parts)
				continue;
			for (size_t k = 0; k < s->v.n; k++) {
				const struct said *said = &s->v.said[k];

				if (said->port != seen->answer->port || !has(library->users, bytes(said->source)))
					continue;
				mine = true;
				exact = exact || (said->kind == EXACT && !said->shared);
				/* older releases have the same name */
				doubt = doubt || said->unknown || (same_words(said->source, "postfix") && !same_words(system_code[system], "trixie") && said->has_limits && !said->least && !said->below);
			}
			for (size_t k = 0; k < s->n_seen; k++)
				if (s->seen[k].answer->port == seen->answer->port) {
					named = named || has(own_name[system], s->seen[k].spoken);
					cached = cached || has(CACHE, s->seen[k].head); /* the library is that of the program in front */
				}
			if (!mine || cached || !(exact || (named && !doubt)) || !has(library->ready, seen->n_parts > 1 ? seen->parts[seen->n_parts - 2] : BYTES("")))
				continue;
			if (has(library->old, seen->parts[seen->n_parts - 1]))
				old = true;
			else if (has(library->new, seen->parts[seen->n_parts - 1]))
				new = true;
		}
		if (!old && !new)
			continue;
		for (size_t k = 0; k < known->n; k++)
			if (new ? older(border->last, known->in[k]) : older(known->in[k], border->first))
				add(s->pool, &same, known->in[k]);
		if (!same.n) /* services with two libraries: the newer one */
			for (size_t k = 0; k < whole.group.n; k++)
				if (older(border->last, whole.group.in[k]))
					add(s->pool, &same, whole.group.in[k]);
		kept = same.n ? same : *known;
	}
	if (!kept.n)
		return;
	whole.how = "mark";
	whole.group = kept;
	weigh(&whole, &kept, LIKELY);
	say(s, 0, false, "openssl", whole);
}

/* When the program started, if it tells how long it runs. What came out later cannot be in it. 0: not known.
 * Only programs that count with a clock that nobody can set. Redis and beanstalkd subtract two times of the day. */
static int64_t started(const struct seen *seen, const char *source, const struct source *about)
{
	struct match match;
	struct bytes text = seen->text;
	int64_t begun, first;

	if (!seen->answer->time || !about->n_made)
		return 0;
	if (same_words(source, "mosquitto") && !starts_with(text.p, "\nHTTP/") && find("\\0\\x12\\$SYS/broker/uptime(\\d{1,12}) seconds", text, 0, &match))
		begun = atoll(text.p + match.from[1]);
	else if (same_words(source, "haproxy") && has(page_of("haproxy"), text) && find("<b>uptime = </b> (\\d{1,9})d (\\d{1,9})h(\\d{1,9})m(\\d{1,9})s", text, 0, &match))
		begun = atoll(text.p + match.from[1]) * DAY + atoll(text.p + match.from[2]) * 3600 + atoll(text.p + match.from[3]) * 60 + atoll(text.p + match.from[4]);
	else
		return 0;
	begun = seen->answer->time - begun;
	first = about->made[0].time;
	for (size_t i = 0; i < about->n_made; i++)
		first = about->made[i].time < first ? about->made[i].time : first;
	return begun >= first ? begun : 0; /* older than the release: a wrong clock */
}

static void find_started(struct state *s)
{
	for (size_t i = 0; i < s->n_seen; i++)
		for (size_t k = 0; k < s->v.n; k++) {
			struct said *said = &s->v.said[k];
			const struct source *about = said->about;
			int64_t begun;

			if (said->port != s->seen[i].answer->port || said->kind != UPSTREAM || !said->has_group || !about || !same_words(about->name, said->source))
				continue;
			begun = started(&s->seen[i], said->source, about);
			for (size_t f = 0; begun && f < about->n_fixes; f++) {
				const int64_t *made = day_of(about->made, about->n_made, about->fixes[f].version);

				if (said->level[f] == MAYBE && made && *made > begun) /* some get it before its day */
					said->level[f] = LIKELY;
			}
		}
}

struct kernel {
	const char *version, *flavour; /* no version: one that is not read here */
};

struct kernels {
	struct kernel in[16];
	size_t n;
};

static void add_kernel(struct kernels *to, struct kernel kernel)
{
	for (size_t i = 0; i < to->n; i++)
		if (same_words(to->in[i].version, kernel.version) && same_words(to->in[i].flavour, kernel.flavour))
			return;
	if (to->n < sizeof(to->in) / sizeof(*to->in))
		to->in[to->n++] = kernel;
}

static int by_kernel(const void *a, const void *b)
{
	const struct kernel *x = a, *y = b;
	int out = strcmp(x->version, y->version);

	return out ? out : strcmp(x->flavour, y->flavour);
}

/* The kernel that runs. In a container it is the one of the computer below. A page can quote the kernel of any computer,
 * so only the places where the two programs put it count. */
static void find_kernels(struct state *s)
{
	struct kernels own = {.n = 0}, passed_on = {.n = 0}, *from;
	int system = s->v.system;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		bool metrics = same_words(seen->answer->question, "http /metrics"), passed;
		const char *place = metrics ? "\\nnode_uname_info\\{[^\\n]*?release=\"([^\"\\n]*)\",sysname=\"Linux\",version=\"([^\"\\n]*)\"" : "Linux \\S+ (\\d[^\\n]*)";
		struct match match, parts;

		if (metrics ? !has(page_of("prometheus-node-exporter"), seen->text) : !same_words(seen->answer->question, "sysdescr"))
			continue;
		/* Some servers in front only write the names in the head in small letters. */
		passed = metrics && (has(PASSED, seen->head) || !has("\\nContent-Type:", seen->spoken));
		for (size_t at = 0; find(place, seen->text, at, &match); at = match.to[0]) {
			struct bytes said = bytes(metrics ? words(s->pool, "%s %s", group(s->pool, seen->text, &match, 1), group(s->pool, seen->text, &match, 2)) : group(s->pool, seen->text, &match, 1));
			struct kernel kernel = {"", said.p};

			if (find("Debian (\\d[\\w.+~]*-[\\w.+~]+) \\(\\d{4}-", said, 0, &parts))
				kernel = (struct kernel){group(s->pool, said, &parts, 1), "generic"};
			else if (find("^(\\d+\\.\\d+\\.\\d+-\\d+)-([a-z][\\w-]*)\\W.{0,40}?#(\\d[\\d.]*(?:~[\\d.]+)?)-Ubuntu", said, 0, &parts))
				kernel = (struct kernel){words(s->pool, "%s.%s", group(s->pool, said, &parts, 1), group(s->pool, said, &parts, 3)), group(s->pool, said, &parts, 2)};
			add_kernel(passed ? &passed_on : &own, kernel);
		}
	}
	from = own.n ? &own : &passed_on;
	qsort(from->in, from->n, sizeof(*from->in), by_kernel); /* of several, always the same one is named */
	for (size_t i = 0; i < from->n; i++)
		for (size_t k = 0; k < s->data->n_sources[system]; k++) {
			struct source *about = &s->data->sources[system][k];
			const struct kernel *kernel = &from->in[i];
			bool fits = same_words(kernel->flavour, "generic") ? same_words(about->name, "linux") || starts_with(about->name, "linux-hwe")
				: same_words(replace(s->pool, "-[\\d.]+$", about->name, ""), words(s->pool, "linux-%s", kernel->flavour));
			struct said said, *old;

			if (!fits || !is_known(about, kernel->version))
				continue;
			said = judge(s->pool, s->data, system, about->name, kernel->version, NULL, 0);
			cautious(&said); /* a kernel can be patched while it runs */
			if (own.n != 1) { /* of a computer behind this one, or one of several */
				lower(&said, LIKELY, MAYBE);
				said.through = true;
				old = said_of(s, 0, about->name);
				for (size_t f = 0; old && f < about->n_fixes; f++)
					if (old->level[f] == MAYBE)
						said.level[f] = MAYBE;
			}
			say(s, 0, false, about->name, said);
		}
}

/* ---- the time of the last update ---- */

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
static struct line *line_up(struct pool *pool, const struct source *about, size_t *n)
{
	struct list names = {0};
	struct line *out;
	double following = INFINITY, soon = INFINITY, came = 0;
	bool *has_day;

	*n = 0;
	if (!about || !about->n_times)
		return NULL;
	for (size_t i = 0; i < about->n_times; i++)
		add(pool, &names, about->times[i].version);
	for (size_t i = 0; i < about->n_versions; i++)
		if (!strstr(about->versions[i].name, "~esm") && !strstr(about->versions[i].name, "+esm"))
			add(pool, &names, about->versions[i].name);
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
static void guess(struct state *s, struct said **list, size_t n_list)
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
		struct line *line = line_up(pool, source_of(s->data, s->v.system, said->source), &n);

		if (exact)
			add(pool, &mine, plain(pool, said->version));
		for (size_t k = 0; !exact && k < said->group.n; k++)
			add(pool, &mine, plain(pool, said->group.in[k]));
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
					add(pool, &fits[i], lines[i][k].version);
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
				add(pool, &same, fits[i].in[k]);
		if (said->kind == EXACT || !same.n || !said->about) /* without one the program is from another time, or the owner set something */
			continue;
		for (size_t k = 0; k < said->group.n; k++)
			if (strstr(said->group.in[k], "esm")) /* those for subscribers of Ubuntu have no day */
				add(pool, &same, said->group.in[k]);
		for (size_t f = 0; f < said->about->n_fixes; f++) {
			size_t missing = 0;

			if (said->level[f] != MAYBE)
				continue;
			for (size_t k = 0; k < same.n; k++)
				missing += misses(&said->about->fixes[f], same.in[k]);
			said->guess[f] = missing == same.n ? GUESS_MISSING : !missing ? GUESS_FIXED : 0;
		}
	}
}

/* ---- all together ---- */

/* Which release it is: each exact package has 100 votes, a date 50, a name 5, a version of the project 3. The SSH server
 * at port 22 has 10,000. */
struct votes {
	int of[SYSTEMS];
	bool voted[SYSTEMS], proof[SYSTEMS], dates[SYSTEMS], words[SYSTEMS];
	struct voice *voices[SYSTEMS];
	size_t n_voices[SYSTEMS];
};

static void speak(struct pool *pool, struct votes *votes, int system, int port, const char *source)
{
	const char *program = family(pool, source);
	size_t n = votes->n_voices[system];

	for (size_t i = 0; i < n; i++)
		if (votes->voices[system][i].port == port && same_words(votes->voices[system][i].program, program))
			return;
	if (!(n & (n - 1))) /* 0 or a power of two: full */
		votes->voices[system] = more(pool, votes->voices[system], n * sizeof(struct voice), (n ? n * 2 : 1) * sizeof(struct voice));
	votes->voices[system][votes->n_voices[system]++] = (struct voice){port, program};
}

static void vote(struct votes *votes, int system, int number)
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
		vote(votes, system, known ? 100 : 50);
		votes->proof[system] = true;
		if (seen->answer->port == 22 && same_words(source, "openssh") && !has(OTHERS, seen->text))
			vote(votes, system, 10000); /* the computer itself: what stands at other ports can run in a container */
		if (!through(s->pool, seen, source))
			speak(s->pool, votes, system, seen->answer->port, source);
		if (!known && project)
			vote(votes, system, 3);
	} else if (project) {
		vote(votes, system, 3);
	}
}

static const char *const build_sources[] = {"redis", "valkey"};

/* Newer packages that the distribution builds for an older release say for which one. */
static const char *const backports[SYSTEMS] = {"~bpo22.04", "~bpo24.04", "~bpo12+", "~bpo13+"};

static int which_release(struct state *s, struct votes *votes)
{
	struct pool *pool = s->pool;
	bool foreign = false;
	int best = -1, exact = 0;
	bool tie = false;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		size_t n;
		const struct dated *dates = dated(s, seen, &n);

		foreign = foreign || has(OTHERS, seen->text);
		for (size_t k = 0; k < n; k++) {
			vote(votes, dates[k].system, 50);
			votes->dates[dates[k].system] = true;
			speak(pool, votes, dates[k].system, seen->answer->port, dates[k].source);
		}
		for (int system = 0; system < SYSTEMS; system++)
			for (int k = 0; k < 2; k++) {
				const char *version = built(pool, source_of(s->data, system, build_sources[k]), seen);

				if (version && is_shown(seen, build_sources[k], upstream(pool, version)))
					speak(pool, votes, system, seen->answer->port, build_sources[k]);
			}
	}
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		for (size_t k = 0; k < seen->n_shown; k++) {
			const char *source = seen->shown[k].source, *version = package(pool, seen->shown[k].version);
			const char *dot = strchr(version, '.'), *end = dot ? strchr(dot + 1, '.') : NULL;
			const char *longer = words(pool, "%s-%.*s", source, (int)(end ? (size_t)(end - version) : strlen(version)), version);

			for (int system = 0; system < SYSTEMS; system++) {
				vote_for_version(s, votes, seen, source, version, system, source_of(s->data, system, source));
				vote_for_version(s, votes, seen, source, version, system, source_of(s->data, system, longer));
				/* Only the computer itself: a single program can be left from before an upgrade. */
				if (strstr(version, backports[system]) && seen->answer->port == 22 && same_words(source, "openssh") && !has(OTHERS, seen->text)) {
					vote(votes, system, 10000);
					votes->proof[system] = true;
				}
			}
		}
		for (int kin = 0; kin < 2; kin++)
			for (int system = 0; system < SYSTEMS && has(kin ? "Debian" : "Ubuntu", seen->spoken); system++)
				if (same_words(system_kin[system], kin ? "debian" : "ubuntu")) {
					vote(votes, system, 5);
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

/* How the packages of a release end, after the part that all of them have, and how newer ones for the same release look.
 * Everything else counts as made for another release: there is no end of ways to write that down. */
#define CHANGED "(?:\\+b\\d+)?(?:[.+~](?i:(?:fips|esm)\\d*|(?:local|ppa)\\d?)(?:\\.\\d+)*)*\\z"
#define OF_UBUNTU(number) {"\\A(?!.*(?:1[4-9]|2\\d)\\.(?:04|10)(?!\\d))(?:\\.\\d+)*" CHANGED, "\\A[^-]+-\\d+(?:ubuntu\\d+(?:\\.\\d+)?\\." number "|(?:ubuntu[\\d.]+)?~bpo" number ")(?:\\.\\d+)*" CHANGED}
#define OF_DEBIAN(number) {"\\A(?:\\.\\d+)?(?:\\+deb" number "u\\d+)?" CHANGED, "\\A[^-]+-\\d+(?:\\.\\d+)*(?:[+~]deb" number "u\\d+|(?:\\+deb\\d+u\\d+)?~bpo" number "\\+\\d+)" CHANGED}
static const char *const own_ssh[SYSTEMS][2] = {OF_UBUNTU("22\\.04"), OF_UBUNTU("24\\.04"), OF_DEBIAN("12"), OF_DEBIAN("13")};

/* Whether an SSH package belongs to this release, also when somebody changed it: "3ubuntu0.10+Fips1" */
static bool is_own_ssh(struct state *s, int system, const char *version)
{
	const struct source *about = source_of(s->data, system, "openssh");

	if (has(own_ssh[system][1], bytes(version)))
		return true;
	for (size_t v = 0; about && v < about->n_versions; v++) {
		const char *begin = stem(s->pool, about->versions[v].name);

		if (starts_with(version, begin) && has(own_ssh[system][0], bytes(version + strlen(begin))))
			return true;
	}
	return false;
}

/* Each release has its own version of OpenSSH. Another one means another release, whatever a date or a word says: Debian
 * gives updates for two releases the same date. The server at port 22 decides, or else one that names its whole package:
 * another one can run in a container. */
static bool confirm(struct state *s, const struct votes *votes)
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
			mine = package(s->pool, shown->version);
			is_package = strchr(mine, '-') != NULL;
			form = is_package ? stem(s->pool, mine) : upstream(s->pool, mine);
			about = source_of(s->data, system, "openssh");
			fits = strstr(mine, backports[system]) != NULL;
			for (size_t v = 0; about && v < about->n_versions; v++)
				fits = fits || same_words(is_package ? stem(s->pool, about->versions[v].name) : about->versions[v].upstream, form);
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

/* What in a version names a release. Who builds a package again for another release adds its name at the end, so the last
 * one counts. */
#define MARK "(?i:(?<![a-z0-9])(?:deb(?:ian)?|bpo)\\d+|(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)(?:1[4-9]|2\\d)\\.?(?:04|10)(?!\\d)|(?<![a-z])(?:trusty|xenial|bionic|focal|groovy|hirsute|impish|jammy|kinetic|lunar|mantic|noble|oracular|plucky|questing|resolute|stretch|buster|bullseye|bookworm|trixie|forky|sid|kali)(?![a-z])|[._~](?:el|fc)\\d+(?![a-z]))"
#define LAST(mark) "(?i:" mark ")(?!.*" MARK ")"
static const char *const own_marks[SYSTEMS] = {LAST("(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)22\\.?04(?!\\d)|(?<![a-z])jammy"), LAST("(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)24\\.?04(?!\\d)|(?<![a-z])noble"), LAST("(?<![a-z0-9])(?:deb(?:ian)?|bpo)12(?!\\d)|(?<![a-z])bookworm"), LAST("(?<![a-z0-9])(?:deb(?:ian)?|bpo)13(?!\\d)|(?<![a-z])trixie")};

/* Whether a package other than OpenSSH was made for another release. One that is not known can also come from the project
 * itself: only a name tells, or "ubuntu" in a version that this release never had. */
static bool is_foreign(struct state *s, const char *source, const char *version)
{
	const char *end = strchr(version, '-');
	const struct source *about = source_of(s->data, s->v.system, source);
	const char *begin = stem(s->pool, replace(s->pool, "(?i)(?:[.+~](?:fips|esm|local|ppa)\\d*(?:\\.\\d+)*)+$", version, ""));

	if (has(MARK, bytes(end)))
		return !has(own_marks[s->v.system], bytes(end));
	for (size_t v = 0; about && v < about->n_versions; v++)
		if (same_words(stem(s->pool, about->versions[v].name), begin))
			return false;
	return (about || starts_with(source, "php")) && has("ubuntu\\d", bytes(end)); /* a package that never had a repair is not in the data */
}

/* Whether something here comes from another release: an exact package that only that one has, an SSH server with a
 * package that the chosen one never had, or a program that names the other system. Then a part of it is a container or
 * another computer, and nobody knows which. */
static bool is_mixed(struct state *s)
{
	/* Only where the package writes the name itself: ProFTPD on Ubuntu says "(Debian)". */
#define NAMED(name) "(?:\\n(?i:Server):[^\\r\\n]*|Dovecot |Postfix )\\(" name "(?:/GNU)?\\)|Exim [\\d.]+ " name "|\\nServer: " name " DLNADOC"
#define TOMCAT(name) "<h3>Apache Tomcat/[\\d.]+ \\(" name "\\)</h3></body>"
#define SAMBA(wide) "S\\0a\\0m\\0b\\0a\\0(?: \\0(?:[\\d.]\\0){1,20}-|,\\0 )\\0" wide "\\0"
	static const char *const other[] = {NAMED("Debian"), NAMED("Ubuntu")};
	static const char *const tomcat[] = {TOMCAT("Debian"), TOMCAT("Ubuntu")};
	static const char *const samba[] = {SAMBA("D\\0e\\0b\\0i\\0a\\0n"), SAMBA("U\\0b\\0u\\0n\\0t\\0u")};
	bool debian = s->v.system >= 0 && same_words(system_kin[s->v.system], "debian");

	for (size_t i = 0; s->v.system >= 0 && i < s->n_seen; i++) {
		if (has(other[debian], s->seen[i].head) || has(tomcat[debian], s->seen[i].text) || (s->seen[i].answer->port == 445 && has(samba[debian], s->seen[i].text)))
			return true;
		for (size_t k = 0; k < s->seen[i].n_shown; k++) {
			const char *source = s->seen[i].shown[k].source, *version = package(s->pool, s->seen[i].shown[k].version), *short_form;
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
			if (strstr(version, backports[s->v.system]))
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
			struct said said = judge(pool, s->data, foreign && !strchr(version, '-') ? -1 : system, source, package(pool, version), NULL, 0);

			if (said.kind == UPSTREAM)
				cautious(&said);
			said.through = through(pool, seen, source);
			if (starts_with(source, "tomcat") && !in_ports(own, n_own, port)) {
				bool elsewhere = false;

				for (size_t o = 0; o < s->n_seen; o++)
					elsewhere = elsewhere || (s->seen[o].answer->port != port && in_ports(own, n_own, s->seen[o].answer->port) && is_shown(&s->seen[o], source, version));
				if (elsewhere)
					continue; /* the same one stands at its own port */
				lower(&said, MAYBE, MAYBE); /* its computer can be another one */
				said.group = (struct list){0};
				said.has_group = true;
			}
			say(s, port, seen->answer->udp, source, said);
		}
	}
	for (size_t i = 0; system >= 0 && i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		int port = seen->answer->port;
		size_t n;
		const struct dated *dates = dated(s, seen, &n);
		struct match match;

		/* The date of a file names the package exactly; where the server also shows a version, both must agree. */
		for (size_t k = 0; k < n; k++) {
			const char *source = dates[k].source, *short_form;
			bool agree = dates[k].system == system, in[SYSTEMS] = {false};
			int homes = 0;
			struct said said;

			short_form = upstream(pool, dates[k].version);
			for (size_t v = 0; v < seen->n_shown; v++)
				if (same_words(family(pool, seen->shown[v].source), family(pool, source)))
					agree = agree && same_words(seen->shown[v].source, source) && is_start(short_form, upstream(pool, words(pool, "%s-0", package(pool, seen->shown[v].version))));
			if (!agree)
				continue;
			for (size_t o = 0; o < n; o++)
				if (same_words(dates[o].source, source) && !in[dates[o].system]) {
					in[dates[o].system] = true;
					homes++;
				}
			said = judge(pool, s->data, system, source, dates[k].version, NULL, 0);
			said.how = "date";
			if (!confirmed || homes != 1) { /* other releases can have this date */
				cautious(&said);
				said.kind = confirmed ? said.kind : UNSURE;
				said.shared = homes > 1;
			}
			say(s, port, seen->answer->udp, source, said);
		}
		for (int k = 0; k < 2; k++) {
			const char *version = built(pool, source_of(s->data, system, build_sources[k]), seen);
			struct said said;

			if (!version || !is_shown(seen, build_sources[k], upstream(pool, version)))
				continue;
			said = judge(pool, s->data, system, build_sources[k], version, NULL, 0);
			said.how = "build";
			if (!confirmed) { /* another release can have the same package */
				cautious(&said);
				said.kind = UNSURE;
			}
			say(s, port, seen->answer->udp, build_sources[k], said);
		}
		if (find("F(?:postmaster|backend_startup)\\.c\\0L(\\d+)", seen->text, 0, &match)) {
			const char *number = group(pool, seen->text, &match, 1);

			for (size_t l = 0; l < s->data->n_lines; l++) {
				const struct line_of_postgres *line = &s->data->lines[l];
				struct source *about = source_of(s->data, system, words(pool, "postgresql-%s", line->main));
				struct said said;

				if (!about || !line->n || !same_words(line->line, number))
					continue;
				said = judge(pool, s->data, system, about->name, line->versions[0], line->versions + 1, line->n - 1);
				cautious(&said);
				said.how = "line";
				say(s, port, seen->answer->udp, about->name, said);
			}
		}
	}
}

/* Whether there are two programs that have no port in common */
static bool are_apart(struct pool *pool, const struct voice *voices, size_t n)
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

struct verdict see(struct pool *pool, const struct data *data, struct answer *answers, size_t n)
{
	struct state s = {.pool = pool, .data = data};
	struct votes votes = {0};
	size_t n_own, n_list = 0;
	const int *own;
	bool confirmed, whole, proof;
	struct said **list;

	s.seen = read_answers(pool, answers, n, &s.n_seen);
	own = direct(&s, &n_own);
	s.v.system = which_release(&s, &votes);
	confirmed = confirm(&s, &votes);
	s.v.apart = is_mixed(&s);
	proof = s.v.system >= 0 && (votes.proof[s.v.system] || (confirmed && votes.dates[s.v.system]));
	say_shown(&s, confirmed, own, n_own);
	if (s.v.system >= 0) {
		for (size_t i = 0; i < s.n_seen; i++)
			hinted(&s, &s.seen[i], own, n_own);
		for (size_t i = 0; i < s.n_seen; i++)
			if (!has_family(&s, s.seen[i].answer->port, "php") && is_behind(&s, s.seen[i].answer->port))
				for (size_t k = 0; k < data->n_sources[s.v.system]; k++) {
					struct source *about = &data->sources[s.v.system][k];
					struct said said;

					if (has("\\Aphp\\d\\.\\d\\z", bytes(about->name)) && !has_family(&s, s.seen[i].answer->port, "php") && release(pool, about, NULL, NULL, &said))
						say(&s, s.seen[i].answer->port, false, about->name, said);
				}
		terrapin(&s);
		marked(&s);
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
			lower(said, LIKELY, MAYBE);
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
	guess(&s, list, n_list);
	return s.v;
}

/* Makes every pattern ready, so that a wrong one shows at once */
void check_rules(void)
{
	struct bytes none = BYTES("");

	for (size_t i = 0; i < n_rules; i++)
		has(rules[i].pattern, none);
	for (size_t i = 0; i < n_hints; i++)
		has(hints[i].pattern, none);
	for (size_t i = 0; i < n_pages; i++)
		has(pages[i].pattern, none);
	for (size_t i = 0; i < n_marks; i++) {
		has(marks[i].whole, none);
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
