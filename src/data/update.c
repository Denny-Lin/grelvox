/* Gets new patch data. It is written beside the old and then takes its place, so nothing that breaks off changes the old. */
#include "../rules.h"

#include <curl/curl.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

#define FEWEST 1000 /* repairs: each release has several thousand */

bool read_day(const char *from, struct tm *to)
{
	int y, m, d;

	if (!from || sscanf(from, "%4d-%2d-%2d", &y, &m, &d) != 3 || y < 2000 || m < 1 || m > 12 || d < 1 || d > 31)
		return false;
	*to = (struct tm){.tm_year = y - 1900, .tm_mon = m - 1, .tm_mday = d};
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
	FILE *file = fopen(path, "wb");
	CURLcode result;

	if (!file)
		die("%s: %s", path, strerror(errno));
	result = get(url, file, error);
	if (!fclose(file) && result == CURLE_OK)
		return true;
	fprintf(stderr, "grelvox: %s: %s\n", url, *error ? error : result ? curl_easy_strerror(result) : "cannot write the file");
	unlink(path);
	return false;
}

/* Ends the program if the new data is worse than none. "has_old": there is a file already */
static void check_data(const struct data *data, const char *url, bool has_old)
{
	struct tm date;

	for (int system = 0; system < SYSTEMS; system++) {
		size_t fixes = 0;

		if (!data->n_sources[system] && has_old)
			die("%s: it has nothing about %s, so the old data stays", url, systems[system].name);
		for (size_t i = 0; i < data->n_sources[system]; i++)
			fixes += data->sources[system][i].n_fixes;
		if (data->n_sources[system] && fixes < FEWEST)
			die("%s: almost no repairs for %s, so the old data stays", url, systems[system].name);
	}
	if (!read_day(data->date, &date))
		die("%s: it does not say how old it is, so the old data stays", url);
}

bool update_data(const char *url, const char *path)
{
	struct pool pool = {0};
	struct data data = {0};
	char *part = words(&pool, "%s.part", path);

	if (!download(url, part)) {
		drop(&pool);
		return false;
	}
	remove_if_dying = part;
	load_data(&data, part); /* ends the program if it cannot be read */
	check_data(&data, url, !access(path, F_OK));
	drop(&data.pool);
	if (rename(part, path))
		die("%s: %s", path, strerror(errno));
	remove_if_dying = NULL;
	drop(&pool);
	return true;
}
