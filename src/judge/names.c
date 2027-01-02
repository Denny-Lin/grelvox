/* Names and versions of packages, and lists of them */
#include "judge.h"

#include <ctype.h>
#include <string.h>

bool same_words(const char *a, const char *b)
{
	return !strcmp(a, b);
}

bool in_list(const struct list *list, const char *word)
{
	for (size_t i = 0; i < list->n; i++)
		if (same_words(list->in[i], word))
			return true;
	return false;
}

void add_word(struct pool *pool, struct list *list, const char *word)
{
	if (in_list(list, word))
		return;
	if (!(list->n & (list->n - 1))) /* grows when it is full: at 0, 1, 2, 4, 8 ... */
		list->in = more(pool, list->in, list->n * sizeof(*list->in),
				(list->n ? list->n * 2 : 1) * sizeof(*list->in));
	list->in[list->n++] = word;
}

bool on_port(const int *ports, size_t n, int port)
{
	for (size_t i = 0; i < n && ports[i]; i++)
		if (ports[i] == port)
			return true;
	return false;
}

/* tomcat9 -> tomcat */
const char *family_of(struct pool *pool, const char *source)
{
	size_t n = strlen(source);

	while (n && (isdigit((unsigned char)source[n - 1]) || source[n - 1] == '-' ||
		     source[n - 1] == '.'))
		n--;
	return copy(pool, source, n).p;
}

/* 2.4.1op1 starts with 2.4, and 2.41 does not */
bool is_start(const char *version, const char *start)
{
	size_t n = strlen(start);

	return !strncmp(version, start, n) && !isdigit((unsigned char)version[n]);
}

const char *replace_all(struct pool *pool, const char *pattern, const char *from, const char *with)
{
	struct bytes in = bytes(from);
	struct match match;
	size_t at = 0;
	struct text out = { .pool = pool };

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

/* Turns the shown text into the way packages are named: "8.9p1 Ubuntu-3ubuntu0.1"
 * -> 8.9p1-3ubuntu0.1 */
const char *package_name(struct pool *pool, const char *version)
{
	/* built again from the same source */
	version = replace_all(pool, "(-[^-]+)\\+b\\d+$", version, "");
	version = replace_all(pool, " (?:Ubuntu|Debian)-|-MariaDB-", version, "-");
	version = replace_all(pool, "-(?:Ubuntu|Debian)$", version, "");
	/* Debian names the package of OpenSSH 10.0p2 10.0p1 */
	return replace_all(pool, "^10\\.0p2(?=-|$)", version, "10.0p1");
}

/* The package without the number of its update: 9.2p1-2+deb12u3 -> 9.2p1-2, 8.9p1-3ubuntu0.6
 * -> 8.9p1-3ubuntu0 */
const char *without_update(struct pool *pool, const char *version)
{
	return replace_all(pool,
			   "\\+deb\\d+u\\d+$|(?<=ubuntu\\d)\\.\\d+$|(?<=ubuntu\\d\\d)\\.\\d+$",
			   plain(pool, version), "");
}

const int64_t *day_of(const struct day *days, size_t n, const char *version)
{
	for (size_t i = 0; i < n; i++)
		if (same_words(days[i].version, version))
			return &days[i].time;
	return NULL;
}

const char *page_of(const char *source)
{
	for (size_t i = 0; i < n_pages; i++)
		if (same_words(pages[i].source, source))
			return pages[i].pattern;
	return NULL;
}

/* All packages that the data names for this source */
bool is_known(const struct source *about, const char *version)
{
	for (size_t i = 0; i < about->n_versions; i++)
		if (same_words(about->versions[i].name, version))
			return true;
	for (size_t i = 0; i < about->n_past; i++)
		if (same_words(about->past[i].name, version))
			return true;
	return false;
}

bool is_package(const struct source *about, const char *version)
{
	if (is_known(about, version))
		return true;
	for (size_t i = 0; i < about->n_fixes; i++)
		if (same_words(about->fixes[i].version, version))
			return true;
	return false;
}
