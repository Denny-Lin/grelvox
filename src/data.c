/* Reads the patch data of the distributions, and compares versions */
#include "rules.h"

#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

const char *const severity_word[SEVERITIES] = {"critical", "high", "medium", "low", "negligible"};

static int order(char c)
{
	if (c == '~')
		return -1;
	if (!c || isdigit((unsigned char)c))
		return 0;
	return isalpha((unsigned char)c) ? c : (unsigned char)c + 256;
}

/* Texts and numbers in turn. Both parts end at "end". */
static int compare_part(const char *a, const char *a_end, const char *b, const char *b_end)
{
#define A (a < a_end ? *a : 0)
#define B (b < b_end ? *b : 0)
	while (a < a_end || b < b_end) {
		int first = 0;

		while ((A && !isdigit((unsigned char)A)) || (B && !isdigit((unsigned char)B))) {
			if (order(A) != order(B))
				return order(A) < order(B) ? -1 : 1;
			a += a < a_end;
			b += b < b_end;
		}
		while (A == '0')
			a++;
		while (B == '0')
			b++;
		while (isdigit((unsigned char)A) && isdigit((unsigned char)B)) {
			if (!first)
				first = A - B;
			a++;
			b++;
		}
		if (isdigit((unsigned char)A))
			return 1;
		if (isdigit((unsigned char)B))
			return -1;
		if (first)
			return first < 0 ? -1 : 1;
	}
	return 0;
#undef A
#undef B
}

int compare_versions(const char *a, const char *b)
{
	const char *in[2] = {a, b}, *dash[2], *end[2];
	long epoch[2];
	int out;

	for (int i = 0; i < 2; i++) {
		const char *colon = strchr(in[i], ':');

		epoch[i] = colon ? strtol(in[i], NULL, 10) : 0;
		in[i] = colon ? colon + 1 : in[i];
		end[i] = in[i] + strlen(in[i]);
		dash[i] = strrchr(in[i], '-');
	}
	if (epoch[0] != epoch[1])
		return epoch[0] < epoch[1] ? -1 : 1;
	out = compare_part(in[0], dash[0] ? dash[0] : end[0], in[1], dash[1] ? dash[1] : end[1]);
	if (out)
		return out;
	return compare_part(dash[0] ? dash[0] + 1 : "", dash[0] ? end[0] : NULL, dash[1] ? dash[1] + 1 : "", dash[1] ? end[1] : NULL);
}

static const char *bare(const char *version)
{
	const char *colon = strchr(version, ':');

	return colon ? colon + 1 : version;
}

/* 1:2.3.16+dfsg1-3ubuntu2 -> 2.3.16 */
const char *upstream(struct pool *pool, const char *version)
{
	const char *from = bare(version), *dash = strrchr(from, '-');
	size_t n = dash && dash != from ? (size_t)(dash - from) : strlen(from);

	for (size_t i = 0; i < n; i++) {
		if (from[i] == '+' || from[i] == '~') {
			n = i;
		} else if (from[i] == '-') { /* 1.2-3really1.1 */
			size_t k = i + 1;

			while (k < n && isdigit((unsigned char)from[k]))
				k++;
			if (n - k >= 6 && !memcmp(from + k, "really", 6))
				n = i;
		}
	}
	return copy(pool, from, n).p;
}

/* Without the number before the colon and without "+ds", "+dfsg1": servers show the version of the project, not that mark. */
const char *plain(struct pool *pool, const char *version)
{
	struct bytes from = bytes(bare(version));
	struct text out = {.pool = pool};
	struct match match;
	size_t at = 0;

	while (find("[+~.](?:ds|dfsg)[\\d.]*(?=-|$)", from, at, &match)) {
		put(&out, from.p + at, match.from[0] - at);
		at = match.to[0];
	}
	put(&out, from.p + at, from.n - at);
	return done(&out).p;
}

struct bytes read_file(struct pool *pool, const char *path)
{
	gzFile file = gzopen(path, "rb");
	struct text out = {.pool = pool};
	char *piece = take(pool, 1 << 18);
	int n, error;

	if (!file)
		die("%s: %s", path, strerror(errno));
	while ((n = gzread(file, piece, 1 << 18)) > 0) {
		if (out.n > 300000000)
			die("%s: too big", path);
		put(&out, piece, (size_t)n);
	}
	if (n < 0)
		die("%s: %s", path, gzerror(file, &error));
	if (gzclose(file) != Z_OK)
		die("%s: the file is not whole", path);
	return done(&out);
}

static struct version *read_versions(struct pool *pool, const struct json *from, size_t *n)
{
	struct version *out;

	*n = 0;
	if (!from || from->kind != LIST)
		return NULL;
	out = take(pool, from->n * sizeof(*out));
	for (size_t i = 0; i < from->n; i++)
		if (from->in[i].kind == WORDS) {
			const char *name = from->in[i].words.p;

			out[(*n)++] = (struct version){name, plain(pool, name), upstream(pool, name)};
		}
	return out;
}

/* Seconds since 1970, or 0 for anything that is no usual time */
int64_t time_of(const struct json *number)
{
	return number && number->kind == NUMBER && number->number > 0 && number->number < 1e11 ? (int64_t)number->number : 0;
}

/* {version: time} */
static struct day *read_days(struct pool *pool, const struct json *from, size_t *n)
{
	struct day *out;

	*n = 0;
	if (!from || from->kind != OBJECT)
		return NULL;
	out = take(pool, from->n * sizeof(*out));
	for (size_t i = 0; i < from->n; i++)
		if (from->in[i].kind == NUMBER || from->in[i].kind == NOTHING)
			out[(*n)++] = (struct day){from->names[i].p, time_of(&from->in[i])};
	return out;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(((const struct source *)a)->name, ((const struct source *)b)->name);
}

/* Newest first: CVE-2026-1234 before CVE-2026-999 and CVE-2025-5000 */
static int by_cve(const void *a, const void *b)
{
	return -compare_versions(((const struct fix *)a)->cve, ((const struct fix *)b)->cve);
}

/* What the data says about a CVE, sorted by its name */
struct rating {
	const char *cve;
	const struct json *about;
};

struct ratings {
	struct rating *severity, *attacks;
	size_t n_severity, n_attacks;
};

static int by_rated(const void *a, const void *b)
{
	return strcmp(((const struct rating *)a)->cve, ((const struct rating *)b)->cve);
}

static void read_ratings(struct pool *pool, const struct json *all, struct ratings *out)
{
	const struct json *severity = at(all, "severity"), *attacks = at(all, "exploited");

	if (severity && severity->kind == OBJECT) {
		out->severity = take(pool, severity->n * sizeof(*out->severity));
		for (size_t i = 0; i < severity->n; i++)
			out->severity[out->n_severity++] = (struct rating){severity->names[i].p, &severity->in[i]};
		qsort(out->severity, out->n_severity, sizeof(*out->severity), by_rated);
	}
	if (attacks && attacks->kind == LIST) {
		out->attacks = take(pool, attacks->n * sizeof(*out->attacks));
		for (size_t i = 0; i < attacks->n; i++)
			if (attacks->in[i].kind == WORDS)
				out->attacks[out->n_attacks++] = (struct rating){attacks->in[i].words.p, NULL};
		qsort(out->attacks, out->n_attacks, sizeof(*out->attacks), by_rated);
	}
}

/* Ubuntu gives each CVE a word of its own, which fits how Ubuntu builds the program. Debian does not, so there the word comes
   from the score, like everybody reads it. Each of them stands in for the other. */
static void rate(struct fix *fix, const struct ratings *ratings, bool ubuntu)
{
	struct rating key = {fix->cve, NULL};
	const struct rating *found = ratings->n_severity ? bsearch(&key, ratings->severity, ratings->n_severity, sizeof(key), by_rated) : NULL;
	const struct json *about = found ? found->about : NULL;
	int word = UNRATED, scored = UNRATED;

	fix->cvss = -1;
	fix->exploited = ratings->n_attacks && bsearch(&key, ratings->attacks, ratings->n_attacks, sizeof(key), by_rated);
	if (about && about->kind == LIST && about->n == 2) {
		const struct json *said = &about->in[0], *score = &about->in[1];

		for (int i = 0; said->kind == WORDS && i < SEVERITIES; i++)
			if (!strcmp(said->words.p, severity_word[i]))
				word = i;
		if (score->kind == NUMBER && score->number >= 0 && score->number <= 10) {
			fix->cvss = score->number;
			scored = fix->cvss >= 9 ? 0 : fix->cvss >= 7 ? 1 : fix->cvss >= 4 ? 2 : fix->cvss > 0 ? 3 : 4;
		}
	}
	fix->by_ubuntu = word != UNRATED && (ubuntu || scored == UNRATED);
	fix->severity = !ratings->severity ? NO_RATINGS : fix->by_ubuntu ? word : scored;
}

static void read_source(struct pool *pool, const struct json *from, struct source *out, const struct ratings *ratings)
{
	const struct json *fixed = at(from, "fixed"), *pro = at(from, "pro"), *dates = at(from, "dates"), *built = at(from, "built");

	if (fixed && fixed->kind == OBJECT) {
		out->fixes = take(pool, fixed->n * sizeof(*out->fixes));
		for (size_t i = 0; i < fixed->n; i++)
			if (fixed->in[i].kind == WORDS) {
				struct fix *fix = &out->fixes[out->n_fixes++];

				*fix = (struct fix){.cve = fixed->names[i].p, .version = fixed->in[i].words.p, .pro = words_at(pro, fixed->names[i].p)};
				rate(fix, ratings, !strcmp(systems[out->system].family, "Ubuntu"));
			}
		qsort(out->fixes, out->n_fixes, sizeof(*out->fixes), by_cve);
	}
	out->versions = read_versions(pool, at(from, "versions"), &out->n_versions);
	out->past = read_versions(pool, at(from, "past"), &out->n_past);
	out->made = read_days(pool, at(from, "made"), &out->n_made);
	out->times = read_days(pool, at(from, "times"), &out->n_times);
	out->secure = read_days(pool, at(from, "secure"), &out->n_secure);
	if (dates && dates->kind == OBJECT) { /* {time: version} */
		out->dates = take(pool, dates->n * sizeof(*out->dates));
		for (size_t i = 0; i < dates->n; i++)
			if (dates->in[i].kind == WORDS)
				out->dates[out->n_dates++] = (struct day){dates->in[i].words.p, strtoll(dates->names[i].p, NULL, 10)};
	}
	if (built && built->kind == OBJECT) { /* {build number: version} */
		out->built = take(pool, built->n * sizeof(*out->built));
		out->builds = take(pool, built->n * sizeof(*out->builds));
		for (size_t i = 0; i < built->n; i++)
			if (built->in[i].kind == WORDS) {
				out->built[out->n_built].version = built->names[i].p;
				out->builds[out->n_built++] = built->in[i].words.p;
			}
	}
}

void load_data(struct data *data, const char *path)
{
	struct pool *pool = &data->pool;
	const char *why = NULL;
	struct json *all = read_json(pool, read_file(pool, path), &why), *lines;
	struct ratings ratings = {0};
	bool any = false;

	if (!all)
		die("%s: %s", path, why);
	read_ratings(pool, all, &ratings);
	data->knows_attacks = ratings.attacks;
	for (int system = 0; system < SYSTEMS; system++) {
		const struct json *from = at(all, systems[system].code);
		struct source *out;

		if (!from) /* the file is older than this release. The others do not need it. */
			continue;
		if (from->kind != OBJECT || !from->n)
			die("%s: no data about %s", path, systems[system].name);
		any = true;
		out = take(pool, from->n * sizeof(*out));
		for (size_t i = 0; i < from->n; i++) {
			out[i].name = from->names[i].p;
			out[i].system = system;
			read_source(pool, &from->in[i], &out[i], &ratings);
		}
		qsort(out, from->n, sizeof(*out), by_name);
		data->sources[system] = out;
		data->n_sources[system] = from->n;
	}
	if (!any)
		die("%s: no data about any system", path);
	lines = at(all, "postgres lines");
	for (size_t i = 0; lines && lines->kind == OBJECT && i < lines->n; i++)
		data->n_lines += lines->in[i].kind == OBJECT ? lines->in[i].n : 0;
	data->lines = take(pool, data->n_lines * sizeof(*data->lines));
	data->n_lines = 0;
	for (size_t i = 0; lines && lines->kind == OBJECT && i < lines->n; i++)
		for (size_t k = 0; lines->in[i].kind == OBJECT && k < lines->in[i].n; k++) {
			const struct json *names = &lines->in[i].in[k];
			struct line_of_postgres *out = &data->lines[data->n_lines++];

			out->main = lines->names[i].p;
			out->line = lines->in[i].names[k].p;
			out->versions = take(pool, names->n * sizeof(*out->versions));
			for (size_t v = 0; names->kind == LIST && v < names->n; v++)
				if (names->in[v].kind == WORDS)
					out->versions[out->n++] = names->in[v].words.p;
		}
	data->date = words_at(at(all, "about"), "date");
}

/* Older data than the program: a computer with a release that it lacks can look like one of the next release */
void warn_if_less(const struct data *data)
{
	for (int system = 0; system < SYSTEMS; system++)
		if (!data->n_sources[system])
			fprintf(stderr, "grelvox: the patch data has nothing about %s, so such a computer can be taken for another one: grelvox --update\n", systems[system].name);
}

struct source *source_of(const struct data *data, int system, const char *name)
{
	struct source key = {.name = name};

	return system < 0 ? NULL : bsearch(&key, data->sources[system], data->n_sources[system], sizeof(key), by_name);
}

/* Writes the new data beside the old and then takes its place, so a download that breaks off changes nothing. */
bool read_day(const char *from, struct tm *to)
{
	int y, m, d;

	if (!from || sscanf(from, "%4d-%2d-%2d", &y, &m, &d) != 3 || y < 2000 || m < 1 || m > 12 || d < 1 || d > 31)
		return false;
	*to = (struct tm){.tm_year = y - 1900, .tm_mon = m - 1, .tm_mday = d};
	return true;
}

bool update_data(const char *url, const char *path)
{
	struct tm date;
	struct pool pool = {0};
	char *part = words(&pool, "%s.part", path), error[CURL_ERROR_SIZE] = "";
	FILE *file = fopen(part, "wb");
	CURL *curl = curl_easy_init();
	struct data data = {0};
	CURLcode result;

	if (!file || !curl)
		die("%s: %s", part, file ? "curl does not start" : strerror(errno));
	curl_easy_setopt(curl, CURLOPT_URL, url);
#if LIBCURL_VERSION_NUM >= 0x075500
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https,file");
	curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS | CURLPROTO_FILE);
	curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
#endif
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 20L);
	curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 100L);
	curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 30L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "grelvox/" VERSION);
	curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, error);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, file);
	result = curl_easy_perform(curl);
	curl_easy_cleanup(curl);
	if (fclose(file) || result != CURLE_OK) {
		fprintf(stderr, "grelvox: %s: %s\n", url, *error ? error : result ? curl_easy_strerror(result) : "cannot write the file");
		unlink(part);
		drop(&pool);
		return false;
	}
	remove_if_dying = part;
	load_data(&data, part); /* ends the program if it cannot be read */
	for (int i = 0; i < SYSTEMS; i++) {
		size_t fixes = 0;

		if (!data.n_sources[i] && !access(path, F_OK))
			die("%s: it has nothing about %s, so the old data stays", url, systems[i].name);
		for (size_t k = 0; k < data.n_sources[i]; k++)
			fixes += data.sources[i][k].n_fixes;
		if (data.n_sources[i] && fixes < 1000) /* each release has several thousand */
			die("%s: almost no repairs for %s, so the old data stays", url, systems[i].name);
	}
	if (!read_day(data.date, &date))
		die("%s: it does not say how old it is, so the old data stays", url);
	drop(&data.pool);
	if (rename(part, path))
		die("%s: %s", path, strerror(errno));
	remove_if_dying = NULL;
	drop(&pool);
	return true;
}
