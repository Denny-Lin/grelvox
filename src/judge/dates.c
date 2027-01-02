/* Dates in the answers and build numbers, which name a package */
#include "judge.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MANY_DATES 10 /* no page of one package has so many */

const char *const build_sources[] = { "redis", "valkey" };

static bool read_date(struct bytes from, int64_t *out)
{
	static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	struct match match;
	char date[40];
	struct tm tm = { 0 };
	const char *month;

	if (!find("\\A(?:\\w{3}, )?(\\d{1,2}) (\\w{3}) (\\d{4}) (\\d\\d):(\\d\\d):(\\d\\d) (?:GMT|UTC|[+-]0000)",
		  from, 0, &match))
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

/* The times of the files that a web server sent, each once, sorted. None if they are too many.
 * "pattern": where a time stands */
static size_t read_stamps(struct pool *pool, struct bytes text, const char *pattern,
			  int64_t stamps[MANY_DATES])
{
	struct list dates = { 0 };
	struct match match;
	size_t n = 0;

	for (size_t at = 0; dates.n < MANY_DATES && find(pattern, text, at, &match);
	     at = match.to[0])
		add_word(pool, &dates, group(pool, text, &match, 1));
	if (dates.n == MANY_DATES)
		return 0;
	for (size_t i = 0; i < dates.n; i++) {
		int64_t stamp;
		size_t k = 0;

		if (!read_date(bytes(dates.in[i]), &stamp))
			continue;
		while (k < n && stamps[k] != stamp)
			k++;
		if (k == n)
			stamps[n++] = stamp;
	}
	qsort(stamps, n, sizeof(*stamps), by_time);
	return n;
}

/* "apache" of "Server: Apache/2.4.52", or NULL */
static const char *server_name(struct pool *pool, struct bytes text)
{
	struct match match;
	char *name;

	if (!find("\\nServer: ([A-Za-z]+)", text, 0, &match))
		return NULL;
	name = group(pool, text, &match, 1);
	for (char *p = name; *p; p++)
		*p = (char)tolower((unsigned char)*p);
	return name;
}

/* The server of RabbitMQ writes the names in the head in small letters. HAProxy does that too, with
 * those of any server behind it, so in other answers they do not count. */
#define RABBITMQ_DATE "\\nlast-modified: ([^\\r\\n]{1,99})\\r\\nserver: Cowboy\\b"
#define ANY_DATE "Last-Modified: ([^\\r\\n]{1,99})"

/* The dates of files (Last-Modified) that are the date of a package, newest last */
struct dated *dated_packages(const struct state *s, const struct seen *seen, size_t *n)
{
	int64_t stamps[MANY_DATES];
	struct dated *out = NULL;
	bool rabbit = has(RABBITMQ_DATE, seen->spoken);
	const char *server = rabbit ? "rabbitmq" : server_name(s->pool, seen->spoken);
	/* the file behind a cache may come from another computer */
	size_t n_stamps = has(CACHE, seen->spoken) ?
				  0 :
				  read_stamps(s->pool, seen->spoken,
					      rabbit ? RABBITMQ_DATE : ANY_DATE, stamps);

	*n = 0;
	for (size_t i = 0; i < n_stamps; i++)
		for (int system = 0; system < SYSTEMS; system++)
			for (size_t k = 0; k < s->data->n_sources[system]; k++) {
				const struct source *about = &s->data->sources[system][k];

				for (size_t day = 0; day < about->n_dates; day++)
					if (about->dates[day].time == stamps[i] &&
					    (!server || strstr(about->name, server))) {
						out = more(s->pool, out, *n * sizeof(*out),
							   (*n + 1) * sizeof(*out));
						out[(*n)++] =
							(struct dated){ system, about->name,
									about->dates[day].version };
					}
			}
	return out;
}

/* The package of Redis or Valkey that was built with the number in the answer, or NULL */
const char *built_package(struct pool *pool, const struct source *about, const struct seen *seen)
{
	struct match match;

	if (about && about->n_built &&
	    find("\\nredis_build_id:([0-9a-f]{8,16})\\r", seen->text, 0, &match)) {
		const char *number = group(pool, seen->text, &match, 1);

		for (size_t i = 0; i < about->n_built; i++)
			if (same_words(about->built[i].version, number))
				return about->builds[i];
	}
	return NULL;
}
