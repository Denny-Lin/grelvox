/* rsync */
#include "ask.h"

#include <string.h>

/* The name of the first folder that rsync offers. A greeting text before the list gives a wrong
 * name, and then the answer is only that there is no such folder. */
static struct bytes first_folder(const struct bytes *got, size_t n)
{
	struct bytes name = { 0 };

	if (n < 2)
		return name;
	name = got[1];
	for (size_t i = 0; i < name.n; i++)
		if (name.p[i] == '\n' || name.p[i] == '\t')
			name.n = i;
	while (name.n && strchr(" \r\v\f", *name.p))
		name.p++, name.n--;
	while (name.n && strchr(" \r\v\f", name.p[name.n - 1]))
		name.n--;
	return name.n && *name.p == '@' ? (struct bytes){ 0 } : name;
}

static struct bytes open_folder(struct pool *pool, struct bytes hello, const struct bytes *got,
				size_t n)
{
	struct bytes folder = first_folder(got, n);

	return folder.n ? JOIN(pool, hello, folder, BYTES("\n")) : NO_BYTES;
}

static struct bytes open_old(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return open_folder(pool, BYTES("@RSYNCD: 29\n"), got, n);
}

static struct bytes open_new(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return open_folder(pool, BYTES("@RSYNCD: 31.0 md5\n"), got, n);
}

/* Only a folder that is open to everybody says OK. Where it wants a password, whatever comes next
 * would count as one. To hang up there sends none, but rsync still writes "auth failed" into its
 * log, once. */
static bool opened(const struct bytes *got, size_t n)
{
	static const char ok[] = "@RSYNCD: OK\n";
	const size_t size = sizeof(ok) - 1;
	struct bytes last = n ? got[n - 1] : NO_BYTES;

	return last.n >= size && !memcmp(last.p + last.n - size, ok, size) &&
	       (last.n == size || last.p[last.n - size - 1] == '\n');
}

/* Asks to write into that folder, and sends nothing. By default it refuses. A folder that everybody
 * may write to starts to receive, gets nothing and ends; no file changes. */
static struct bytes write_here(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return opened(got, n) ?
		       JOIN(pool, BYTES("--server\n.\n"), first_folder(got, n), BYTES("/\n\n")) :
		       NO_BYTES;
}

/* Asks to read from that folder, without changing anything. */
static struct bytes read_here(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	(void)ip;
	return opened(got, n) ? JOIN(pool, BYTES("--server\0--sender\0-ne.LsfxCIvu\0.\0"),
				     first_folder(got, n), BYTES("/\0\0")) :
				NO_BYTES;
}

/* Starts twice: first only for the list of folders, then to open the first of them */
static void list_folders(struct maker *m, const char *name)
{
	question(m, name);
	wait_first(m);
	say(m, "@RSYNCD: 29\n#list\n");
	step(m, AGAIN, NO_BYTES);
	wait_first(m);
}

void ask_rsync(struct maker *m)
{
	question(m, "greeting");
	wait_first(m);
	list_folders(m, "refusal");
	build(m, open_old);
	build(m, write_here);
	list_folders(m, "rule");
	build(m, open_new);
	build(m, read_here);
	/* no version knows this rule, so the request ends before any file is looked at */
	say(m, "\3md5\x10\0\0\7\x08\0\0\0lab rule\0\0\0\0");
}
