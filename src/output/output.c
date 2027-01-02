/* What both kinds of output share: see text.c and json.c */
#include "output.h"

#include <string.h>
#include <time.h>

/* How sure it is that this fix is missing. -1: it is not missing. */
int word_of(const struct verdict *verdict, size_t fix)
{
	switch (verdict->level[fix]) {
	case CERTAIN:
		return W_CERTAIN;
	case LIKELY:
		return W_LIKELY;
	case MAYBE:
		return verdict->guess[fix] == GUESS_MISSING ? W_INFERRED :
		       verdict->guess[fix] == GUESS_FIXED   ? W_FIXED :
							      W_MAYBE;
	}
	return -1;
}

bool is_judged(const struct verdict *verdict)
{
	return verdict->about && !verdict->unknown;
}

const char *package_of(const struct verdict *verdict)
{
	return verdict->about ? verdict->about->name : verdict->source;
}

void day(char *to, size_t size, double time, bool exact)
{
	time_t seconds = time > 0 && time < 1e11 ? (time_t)time : 0;
	struct tm tm;

	if (!gmtime_r(&seconds, &tm) || !(exact ? strftime(to, size, "%Y-%m-%dT%H:%M:%SZ", &tm) :
						  strftime(to, size, "%Y-%m-%d", &tm)))
		snprintf(to, size, "?");
}

const char *link_of(const struct verdict *verdict)
{
	return verdict->system >= 0 && !strcmp(systems[verdict->system].family, "Debian") ?
		       "https://security-tracker.debian.org/tracker/" :
		       "https://ubuntu.com/security/";
}

/* An address of a network where nobody answers. Most of them belong to no computer, so this is no
 * fault. */
bool is_empty(const struct host *host)
{
	return !host->alive && !host->single &&
	       (!host->unfinished || starts_with(host->unfinished, "no answer"));
}

/* Whether anything is known about the program behind an open port. What is found at a second port
 * of the same program can stand at its main one, but not the other way round. */
bool knows_port(const struct report *report, int port)
{
	int main_one = plain_port(main_port(port));

	for (size_t i = 0; i < report->n; i++) {
		const struct verdict *verdict = &report->verdicts[i];

		if (!verdict->udp && *verdict->source != '?' &&
		    (verdict->port == port || verdict->port == main_one))
			return true;
	}
	return false;
}

/* The surest word for this fix among the programs of the same package, from the first one on. -1:
 * it is not missing. */
static int surest_word(const struct report *report, size_t first, size_t fix)
{
	int word = -1;

	for (size_t i = first; i < report->n; i++) {
		int other = report->verdicts[i].about == report->verdicts[first].about ?
				    word_of(&report->verdicts[i], fix) :
				    -1;

		if (other >= 0 && (word < 0 || other < word))
			word = other;
	}
	return word;
}

static bool is_counted(const struct report *report, size_t at)
{
	for (size_t i = 0; i < at; i++)
		if (report->verdicts[i].about == report->verdicts[at].about)
			return true;
	return false;
}

/* Each missing fix of a package counts once for each computer, with the surest word. */
static void count_fixes(const struct report *report, struct totals *totals)
{
	size_t n[WORDS_N] = { 0 };

	for (size_t i = 0; i < report->n; i++) {
		if (!report->verdicts[i].about || is_counted(report, i))
			continue;
		for (size_t f = 0; f < report->verdicts[i].about->n_fixes; f++) {
			int word = surest_word(report, i, f);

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
	totals->unknown += result->host->alive && result->report.system < 0;
	count_fixes(&result->report, totals);
}
