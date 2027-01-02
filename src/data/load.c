/* Reads the patch data of the distributions */
#include "../systems.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

const char *const severity_word[SEVERITIES] = { "critical", "high", "medium", "low", "negligible" };

/* Reads a file, also one packed with gzip. NULL, or why it cannot be read */
const char *try_read_file(struct pool *pool, const char *path, struct bytes *to)
{
	gzFile file = gzopen(path, "rb");
	struct text out = { .pool = pool };
	char *piece = take(pool, 1 << 18);
	const char *why = NULL;
	int n, error;

	if (!file)
		return words(pool, "%s", strerror(errno));
	while (!why && (n = gzread(file, piece, 1 << 18)) != 0) {
		if (n < 0)
			why = words(pool, "%s", gzerror(file, &error));
		else if (out.n > 300000000)
			why = "too big";
		else
			put(&out, piece, (size_t)n);
	}
	if (gzclose(file) != Z_OK && !why)
		why = "the file is not whole";
	*to = done(&out);
	return why;
}

struct bytes read_file(struct pool *pool, const char *path)
{
	struct bytes out;
	const char *why = try_read_file(pool, path, &out);

	if (why)
		die("%s: %s", path, why);
	return out;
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

			out[(*n)++] =
				(struct version){ name, plain(pool, name), upstream(pool, name) };
		}
	return out;
}

/* Seconds since 1970, or 0 for anything that is no usual time */
int64_t time_of(const struct json *number)
{
	return number && number->kind == NUMBER && number->number > 0 && number->number < 1e11 ?
		       (int64_t)number->number :
		       0;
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
			out[(*n)++] = (struct day){ from->names[i].p, time_of(&from->in[i]) };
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
			out->severity[out->n_severity++] =
				(struct rating){ severity->names[i].p, &severity->in[i] };
		qsort(out->severity, out->n_severity, sizeof(*out->severity), by_rated);
	}
	if (attacks && attacks->kind == LIST) {
		out->attacks = take(pool, attacks->n * sizeof(*out->attacks));
		for (size_t i = 0; i < attacks->n; i++)
			if (attacks->in[i].kind == WORDS)
				out->attacks[out->n_attacks++] =
					(struct rating){ attacks->in[i].words.p, NULL };
		qsort(out->attacks, out->n_attacks, sizeof(*out->attacks), by_rated);
	}
}

/* Ubuntu gives each CVE a word of its own, which fits how Ubuntu builds the program. Debian does
   not, so there the word comes from the score, like everybody reads it. Each of them stands in for
   the other. */
static void rate(struct fix *fix, const struct ratings *ratings, bool ubuntu)
{
	struct rating key = { fix->cve, NULL };
	const struct rating *found = ratings->n_severity ?
					     bsearch(&key, ratings->severity, ratings->n_severity,
						     sizeof(key), by_rated) :
					     NULL;
	const struct json *about = found ? found->about : NULL;
	int word = UNRATED, scored = UNRATED;

	fix->cvss = -1;
	fix->exploited = ratings->n_attacks &&
			 bsearch(&key, ratings->attacks, ratings->n_attacks, sizeof(key), by_rated);
	if (about && about->kind == LIST && about->n == 2) {
		const struct json *given = &about->in[0], *score = &about->in[1];

		for (int i = 0; given->kind == WORDS && i < SEVERITIES; i++)
			if (!strcmp(given->words.p, severity_word[i]))
				word = i;
		if (score->kind == NUMBER && score->number >= 0 && score->number <= 10) {
			fix->cvss = score->number;
			scored = fix->cvss >= 9 ? 0 :
				 fix->cvss >= 7 ? 1 :
				 fix->cvss >= 4 ? 2 :
				 fix->cvss > 0	? 3 :
						  4;
		}
	}
	fix->by_ubuntu = word != UNRATED && (ubuntu || scored == UNRATED);
	fix->severity = !ratings->severity ? NO_RATINGS : fix->by_ubuntu ? word : scored;
}

static void read_source(struct pool *pool, const struct json *from, struct source *out,
			const struct ratings *ratings)
{
	const struct json *fixed = at(from, "fixed"), *pro = at(from, "pro"),
			  *dates = at(from, "dates"), *built = at(from, "built");

	if (fixed && fixed->kind == OBJECT) {
		out->fixes = take(pool, fixed->n * sizeof(*out->fixes));
		for (size_t i = 0; i < fixed->n; i++)
			if (fixed->in[i].kind == WORDS) {
				struct fix *fix = &out->fixes[out->n_fixes++];

				*fix = (struct fix){ .cve = fixed->names[i].p,
						     .version = fixed->in[i].words.p,
						     .pro = words_at(pro, fixed->names[i].p) };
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
				out->dates[out->n_dates++] =
					(struct day){ dates->in[i].words.p,
						      strtoll(dates->names[i].p, NULL, 10) };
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

static void load_system(struct data *data, int system, const struct json *from,
			const struct ratings *ratings)
{
	struct source *out = take(&data->pool, from->n * sizeof(*out));

	for (size_t i = 0; i < from->n; i++) {
		out[i].name = from->names[i].p;
		out[i].system = system;
		read_source(&data->pool, &from->in[i], &out[i], ratings);
	}
	qsort(out, from->n, sizeof(*out), by_name);
	data->sources[system] = out;
	data->n_sources[system] = from->n;
}

/* {main version: {line: [version]}}: the line of its source code that an error names, for each
 * version of PostgreSQL */
static void load_postgres_lines(struct data *data, const struct json *all)
{
	size_t n = 0;

	if (!all || all->kind != OBJECT)
		return;
	for (size_t i = 0; i < all->n; i++)
		n += all->in[i].kind == OBJECT ? all->in[i].n : 0;
	data->lines = take(&data->pool, n * sizeof(*data->lines));
	for (size_t i = 0; i < all->n; i++) {
		const struct json *lines = &all->in[i];

		for (size_t k = 0; lines->kind == OBJECT && k < lines->n; k++) {
			const struct json *versions = &lines->in[k];
			struct line_of_postgres *out = &data->lines[data->n_lines++];

			*out = (struct line_of_postgres){
				.main = all->names[i].p,
				.line = lines->names[k].p,
				.versions = take(&data->pool, versions->n * sizeof(*out->versions))
			};
			for (size_t v = 0; versions->kind == LIST && v < versions->n; v++)
				if (versions->in[v].kind == WORDS)
					out->versions[out->n++] = versions->in[v].words.p;
		}
	}
}

void load_data(struct data *data, const char *path)
{
	const char *why = NULL;
	struct json *all = read_json(&data->pool, read_file(&data->pool, path), &why);
	struct ratings ratings = { 0 };
	bool any = false;

	if (!all)
		die("%s: %s", path, why);
	read_ratings(&data->pool, all, &ratings);
	data->knows_attacks = ratings.attacks;
	for (int system = 0; system < SYSTEMS; system++) {
		const struct json *from = at(all, systems[system].code);

		if (!from) /* the file is older than this release. The others do not need it. */
			continue;
		if (from->kind != OBJECT || !from->n)
			die("%s: no data about %s", path, systems[system].name);
		any = true;
		load_system(data, system, from, &ratings);
	}
	if (!any)
		die("%s: no data about any system", path);
	load_postgres_lines(data, at(all, "postgres lines"));
	data->date = words_at(at(all, "about"), "date");
}

/* Older data than the program: a computer with a release that it lacks can look like one of the
 * next release */
void warn_if_less(const struct data *data)
{
	for (int system = 0; system < SYSTEMS; system++)
		if (!data->n_sources[system])
			fprintf(stderr,
				"grelvox: the patch data has nothing about %s, so such a computer can be taken for another one: grelvox --update\n",
				systems[system].name);
}

struct source *source_of(const struct data *data, int system, const char *name)
{
	struct source key = { .name = name };

	if (system < 0 || !data->n_sources[system])
		return NULL;
	return bsearch(&key, data->sources[system], data->n_sources[system], sizeof(key), by_name);
}
