/* Dates in the answers and build numbers, which name a package */
#include "judge.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const char *const build_sources[] = {"redis", "valkey"};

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
struct dated *dated_packages(const struct state *s, const struct seen *seen, size_t *n)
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
		add_word(s->pool, &dates, group(s->pool, text, &match, 1));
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
const char *built_package(struct pool *pool, const struct source *about, const struct seen *seen)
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
