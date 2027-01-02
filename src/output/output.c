/* What both kinds of output share: see text.c and json.c */
#include "output.h"

#include <string.h>
#include <time.h>

/* How sure it is that this fix is missing. -1: it is not missing. */
int word_of(const struct said *said, size_t fix)
{
	switch (said->level[fix]) {
	case CERTAIN:
		return W_CERTAIN;
	case LIKELY:
		return W_LIKELY;
	case MAYBE:
		return said->guess[fix] == GUESS_MISSING ? W_INFERRED : said->guess[fix] == GUESS_FIXED ? W_FIXED : W_MAYBE;
	}
	return -1;
}

bool is_judged(const struct said *said)
{
	return said->about && !said->unknown;
}

const char *package_of(const struct said *said)
{
	return said->about ? said->about->name : said->source;
}

void day(char *to, size_t size, double time, bool exact)
{
	time_t seconds = time > 0 && time < 1e11 ? (time_t)time : 0;
	struct tm tm;

	if (!gmtime_r(&seconds, &tm) || !(exact ? strftime(to, size, "%Y-%m-%dT%H:%M:%SZ", &tm) : strftime(to, size, "%Y-%m-%d", &tm)))
		snprintf(to, size, "?");
}

const char *link_of(const struct said *said)
{
	return said->system >= 0 && !strcmp(systems[said->system].family, "Debian") ? "https://security-tracker.debian.org/tracker/" : "https://ubuntu.com/security/";
}

/* An address of a network where nobody answers. Most of them belong to no computer, so this is no fault. */
bool is_empty(const struct host *host)
{
	return !host->alive && !host->single && (!host->unfinished || starts_with(host->unfinished, "no answer"));
}

/* Whether anything is known about the program behind an open port */
bool knows_port(const struct verdict *v, int port)
{
	port = main_port(port);
	for (size_t i = 0; i < v->n; i++)
		if (!v->said[i].udp && *v->said[i].source != '?' && v->said[i].port && plain_port(v->said[i].port) == plain_port(port))
			return true;
	return false;
}

/* The surest word for this fix among the programs of the same package, from the first one on. -1: it is not missing. */
static int surest_word(const struct verdict *v, size_t first, size_t fix)
{
	int word = -1;

	for (size_t i = first; i < v->n; i++) {
		int other = v->said[i].about == v->said[first].about ? word_of(&v->said[i], fix) : -1;

		if (other >= 0 && (word < 0 || other < word))
			word = other;
	}
	return word;
}

static bool is_counted(const struct verdict *v, size_t at)
{
	for (size_t i = 0; i < at; i++)
		if (v->said[i].about == v->said[at].about)
			return true;
	return false;
}

/* Each missing fix of a package counts once for each computer, with the surest word. */
static void count_fixes(const struct verdict *v, struct totals *totals)
{
	size_t n[WORDS_N] = {0};

	for (size_t i = 0; i < v->n; i++) {
		if (!v->said[i].about || is_counted(v, i))
			continue;
		for (size_t f = 0; f < v->said[i].about->n_fixes; f++) {
			int word = surest_word(v, i, f);

			if (word >= 0)
				n[word]++;
		}
	}
	totals->certain += n[W_CERTAIN];
	totals->likely += n[W_LIKELY];
	totals->inferred += n[W_INFERRED];
	totals->maybe += n[W_MAYBE];
	totals->fixed += n[W_FIXED];
}

void count_result(const struct result *result, struct totals *totals)
{
	totals->alive += result->host->alive;
	if (is_empty(result->host)) {
		totals->silent++;
		totals->cut += result->host->untried > 0;
	} else {
		totals->unfinished += result->host->unfinished != NULL;
	}
	totals->unknown += result->host->alive && result->verdict.system < 0;
	count_fixes(&result->verdict, totals);
}
