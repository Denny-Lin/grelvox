/* Gets new patch data. It is written beside the old and then takes its place, so nothing that
 * breaks off changes the old. */
#include "../systems.h"

#include <curl/curl.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

bool read_day(const char *from, struct tm *to)
{
	int y, m, d;

	if (!from || sscanf(from, "%4d-%2d-%2d", &y, &m, &d) != 3 || y < 2000 || m < 1 || m > 12 ||
	    d < 1 || d > 31)
		return false;
	*to = (struct tm){ .tm_year = y - 1900, .tm_mon = m - 1, .tm_mday = d };
	return true;
}

static CURLcode get(const char *url, FILE *file, char *error)
{
	CURL *curl = curl_easy_init();
	CURLcode result;

	if (!curl)
		die("curl does not start");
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
	return result;
}

static bool download(const char *url, const char *path)
{
	char error[CURL_ERROR_SIZE] = "";
	FILE *file;
	CURLcode result;

	unlink(path); /* a link there would lead to another file */
	file = fopen(path, "wb");
	if (!file)
		die("%s: %s", path, strerror(errno));
	result = get(url, file, error);
	if (!fclose(file) && result == CURLE_OK)
		return true;
	fprintf(stderr, "grelvox: %s: %s\n", url,
		*error ? error :
		result ? curl_easy_strerror(result) :
			 "cannot write the file");
	unlink(path);
	return false;
}

/* What is known about the file that is there already */
struct earlier {
	bool has[SYSTEMS];
	const char *date;
};

/* A file that is broken has nothing, so that a good one can take its place. */
static struct earlier read_earlier(struct pool *pool, const char *path)
{
	struct earlier out = { 0 };
	struct bytes file;
	const struct json *all;
	const char *why;

	if (access(path, F_OK) || try_read_file(pool, path, &file))
		return out;
	all = read_json(pool, file, &why);
	if (!all)
		return out;
	for (int system = 0; system < SYSTEMS; system++) {
		const struct json *from = at(all, systems[system].code);

		out.has[system] = from && from->kind == OBJECT && from->n;
	}
	out.date = words_at(at(all, "about"), "date");
	return out;
}

/* 0 if it is no day */
static time_t start_of(const char *date)
{
	struct tm day;

	return read_day(date, &day) ? timegm(&day) : 0;
}

/* Ends the program if the new data is older than what is there, or of a day that is still to come:
 * then nobody would be told any more that it is old. */
static void check_date(const struct data *data, const char *url, const struct earlier *earlier)
{
	time_t now = start_of(data->date), before = start_of(earlier->date);
	time_t soon = time(NULL) + 2 * 86400; /* clocks differ */

	if (!now)
		die("%s: it does not say how old it is, so the old data stays", url);
	if (now > soon)
		die("%s: it is of %s, which is still to come, so the old data stays", url,
		    data->date);
	if (now < before && before <= soon)
		die("%s: it is of %s, and the one here of %s, so the old data stays", url,
		    data->date, earlier->date);
}

/* Ends the program if the new data is worse than what is there */
static void check_data(const struct data *data, const char *url, const struct earlier *earlier)
{
	for (int system = 0; system < SYSTEMS; system++) {
		size_t fixes = 0;

		if (!data->n_sources[system] && earlier->has[system])
			die("%s: it has nothing about %s, so the old data stays", url,
			    systems[system].name);
		for (size_t i = 0; i < data->n_sources[system]; i++)
			fixes += data->sources[system][i].n_fixes;
		if (data->n_sources[system] && fixes < systems[system].repairs / 10)
			die("%s: almost no repairs for %s, so the old data stays", url,
			    systems[system].name);
	}
	check_date(data, url, earlier);
}

bool update_data(const char *url, const char *path)
{
	struct pool pool = { 0 };
	struct data data = { 0 };
	struct earlier earlier;
	char *part = words(&pool, "%s.part", path);

	if (!download(url, part)) {
		drop(&pool);
		return false;
	}
	remove_if_dying = part;
	load_data(&data, part); /* ends the program if it cannot be read */
	earlier = read_earlier(&pool, path);
	check_data(&data, url, &earlier);
	drop(&data.pool);
	if (rename(part, path))
		die("%s: %s", path, strerror(errno));
	remove_if_dying = NULL;
	drop(&pool);
	return true;
}
