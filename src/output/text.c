/* What people read */
#include "output.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BOLD "\033[1m"
#define PLAIN "\033[0m"
#define TOO_MANY 20 /* more services or ports than this are only listed with -v */

static const char *const big_words[] = {"CERTAIN", "LIKELY", "INFERRED", "MAYBE", ""};
static const char *const colors[] = {"\033[1;31m", "\033[31m", "\033[33m", "\033[2m", ""};

/* Where to write, and how */
struct paper {
	FILE *to;
	bool color, verbose;
};

/* What was written about one computer so far */
struct summary {
	size_t maybe, places, fixed; /* CVEs with MAYBE, the programs that have them, and CVEs that are probably fixed */
	bool any, judged; /* whether a row was written, and whether any program could be judged */
};

/* A text from a server or from a file can have signs that change the screen. */
static void print_safe(FILE *to, const char *from)
{
	for (; *from; from++)
		fputc((unsigned char)*from < 32 || (unsigned char)*from > 126 ? '?' : *from, to);
}

/* A name that the user gave can have other letters. */
static void print_name(FILE *to, const char *from)
{
	char name[1000];

	snprintf(name, sizeof(name), "%s", from);
	clean(name);
	fputs(name, to);
}

static void port_name(char *to, size_t size, const struct said *said)
{
	if (said->port)
		snprintf(to, size, "%d/%s", said->port, said->udp ? "udp" : "tcp");
	else
		snprintf(to, size, "-");
}

/* The same package behind two ports: a web server with and without TLS, for example */
static bool is_twin(const struct said *a, const struct said *b)
{
	return a->about && a->about == b->about && a->port && b->port && a->through == b->through && !strcmp(a->version, b->version) && !memcmp(a->level, b->level, a->about->n_fixes)
		&& !memcmp(a->guess, b->guess, a->about->n_fixes);
}

static int by_place(const void *a, const void *b)
{
	const struct said *x = *(const struct said *const *)a, *y = *(const struct said *const *)b;

	return x->port != y->port ? x->port - y->port : strcmp(x->source, y->source);
}

static void print_fix(FILE *to, const struct said *said, const struct fix *fix)
{
	fputs("              ", to);
	print_safe(to, fix->cve);
	fprintf(to, "%*s ", strlen(fix->cve) < 16 ? 16 - (int)strlen(fix->cve) : 0, "");
	if (fix->severity != NO_RATINGS)
		fprintf(to, "%-10s  ", fix->severity < SEVERITIES ? severity_word[fix->severity] : "not rated");
	fputs("fixed in ", to);
	print_safe(to, fix->version);
	fprintf(to, "%*s %s", strlen(fix->version) < 32 ? 32 - (int)strlen(fix->version) : 0, "", link_of(said));
	print_safe(to, fix->cve);
	fputs(fix->exploited ? "  USED IN ATTACKS\n" : "\n", to);
}

/* How bad the missing repairs of a program are: what should be repaired first */
static void print_worst(FILE *to, const size_t rated[NO_RATINGS + 1], size_t attacks, size_t n)
{
	int worst = 0;
	const char *between = " (";

	while (worst < SEVERITIES && !rated[worst])
		worst++;
	for (int i = 0; n > 1 && i < 2; i++)
		if (rated[i]) {
			fprintf(to, "%s%zu %s", between, rated[i], severity_word[i]);
			between = ", ";
		}
	if (worst < SEVERITIES && (n == 1 || worst > 1)) {
		fprintf(to, "%s%s%s", between, n > 1 && worst < SEVERITIES - 1 ? "at most " : "", severity_word[worst]);
		between = ", ";
	}
	if (rated[UNRATED]) {
		fputs(between, to);
		if (rated[UNRATED] < n)
			fprintf(to, "%zu ", rated[UNRATED]);
		fputs("not rated", to);
		between = ", ";
	}
	if (attacks) {
		fputs(between, to);
		if (n > 1)
			fprintf(to, "%zu ", attacks);
		fputs("USED IN ATTACKS", to);
		between = ", ";
	}
	if (*between == ',')
		fputc(')', to);
}

static void print_row(FILE *to, const struct said *said, const char *ports, int word, bool color, bool verbose)
{
	const char *newest = NULL;
	size_t n = 0, attacks = 0, rated[NO_RATINGS + 1] = {0};

	for (size_t f = 0; f < said->about->n_fixes; f++)
		if (word_of(said, f) == word) {
			const struct fix *fix = &said->about->fixes[f];

			newest = !newest || older(newest, fix->version) ? fix->version : newest;
			rated[fix->severity]++;
			attacks += fix->exploited;
			n++;
		}
	if (!n)
		return;
	fprintf(to, "  %s%-8s%s  %-11s  ", color ? colors[word] : "", big_words[word], color ? "\033[0m" : "", ports);
	print_safe(to, package_of(said));
	fputc(' ', to);
	if (*said->version)
		print_safe(to, said->version);
	else
		fputs("(version not shown)", to);
	fprintf(to, "  %zu CVE%s", n, n > 1 ? "s" : "");
	print_worst(to, rated, attacks, n);
	fputs(", update to ", to);
	print_safe(to, newest);
	fputs(said->through ? " (may be a computer behind this one)\n" : "\n", to);
	for (int i = 0; verbose && i < 2 * (NO_RATINGS + 1); i++) /* first what is used in attacks, and the worst first */
		for (size_t f = 0; f < said->about->n_fixes; f++) {
			const struct fix *fix = &said->about->fixes[f];

			if (word_of(said, f) == word && fix->exploited == (i <= NO_RATINGS) && fix->severity == i % (NO_RATINGS + 1))
				print_fix(to, said, fix);
		}
}

static void print_reason(FILE *to, const struct host *host, bool color)
{
	fputs(color ? "  \033[1;35mNOT FINISHED\033[0m  " : "  NOT FINISHED  ", to);
	print_safe(to, host->unfinished);
	fputc('\n', to);
}

/* All that are supported: "Ubuntu 22.04 and 24.04, Debian 12 and 13" */
static void print_systems(FILE *to)
{
	for (int i = 0; i < SYSTEMS; i++) {
		bool first = !i || strcmp(systems[i].family, systems[i - 1].family), last = i + 1 == SYSTEMS || strcmp(systems[i].family, systems[i + 1].family);

		if (first)
			fprintf(to, "%s%s", i ? ", " : "", systems[i].name);
		else
			fprintf(to, "%s%s", last ? " and " : ", ", systems[i].number);
	}
	fputc('\n', to);
}

static void print_address(const struct paper *paper, const struct host *host)
{
	FILE *to = paper->to;

	fputs(paper->color ? "\n" BOLD : "\n", to);
	print_name(to, host->ip);
	fputs(paper->color ? PLAIN : "", to);
	if (host->name && strcmp(host->name, host->ip)) {
		fputs(" (", to);
		print_name(to, host->name);
		fputc(')', to);
	}
}

static void print_silence(const struct paper *paper, const struct host *host)
{
	if (host->unfinished && !starts_with(host->unfinished, "no answer")) {
		fputc('\n', paper->to);
		print_reason(paper->to, host, paper->color);
		return;
	}
	fputs("  ", paper->to);
	print_safe(paper->to, host->unfinished ? host->unfinished : "no answer");
	fputc('\n', paper->to);
}

/* The system, and when it was last updated */
static void print_system(const struct paper *paper, const struct verdict *v)
{
	char from[16], end[16];

	fprintf(paper->to, "  %s", v->system >= 0 ? systems[v->system].name : "system not known");
	if (v->has_span) {
		day(from, sizeof(from), v->from, false);
		day(end, sizeof(end), v->to < INFINITY ? v->to : 0, false);
		if (v->to < INFINITY && v->to < (double)time(NULL))
			fprintf(paper->to, ", probably last updated between %s and %s", from, end);
		else
			fprintf(paper->to, ", probably updated after %s", from);
	} else if (v->mixed) {
		fputs(", its programs are from different times", paper->to);
	}
	fputc('\n', paper->to);
}

/* A release without free updates: then the patch data stands still too. */
static void print_outdated(const struct paper *paper, const struct system *system)
{
	char today[16];

	day(today, sizeof(today), (double)time(NULL), false);
	if (strcmp(system->until, today) >= 0)
		return;
	fprintf(paper->to, "  OUTDATED  %s has had no free updates since %s. Holes found later are not listed here: install a newer release%s\n",
		system->name, system->until, !strcmp(system->family, "Ubuntu") ? ", or get Ubuntu Pro" : "");
}

/* "22/tcp,2222/tcp": all ports with the same package */
static void list_ports(char *to, size_t size, const struct said *const *said, size_t n)
{
	port_name(to, size, said[0]);
	for (size_t i = 1; i < n; i++) {
		size_t used = strlen(to);

		if (!is_twin(said[0], said[i]) || used >= size - 16)
			continue;
		to[used] = ',';
		port_name(to + used + 1, size - used - 1, said[i]);
	}
}

static bool had_twin(const struct said *const *said, size_t at)
{
	for (size_t i = 0; i < at; i++)
		if (is_twin(said[i], said[at]))
			return true;
	return false;
}

static size_t count_word(const struct said *said, int word)
{
	size_t n = 0;

	for (size_t f = 0; said->about && f < said->about->n_fixes; f++)
		n += word_of(said, f) == word;
	return n;
}

/* One row for each program, the surest first */
static struct summary print_rows(const struct paper *paper, const struct said *const *said, size_t n_said)
{
	struct summary out = {0};

	for (int word = 0; word < WORDS_N; word++)
		for (size_t i = 0; i < n_said; i++) {
			char ports[128];
			size_t n;

			if (had_twin(said, i))
				continue;
			n = count_word(said[i], word);
			out.judged = out.judged || is_judged(said[i]);
			if (word == W_FIXED) {
				out.fixed += n;
				continue;
			}
			out.any = out.any || n;
			if (word == W_MAYBE && !paper->verbose) {
				out.maybe += n;
				out.places += n > 0;
			} else if (n) {
				list_ports(ports, sizeof(ports), said + i, n_said - i);
				print_row(paper->to, said[i], ports, word, paper->color, paper->verbose);
			}
		}
	return out;
}

static void print_nothing(const struct paper *paper, const struct verdict *v, bool judged)
{
	if (v->system < 0 && !v->torn) {
		fputs("  Nothing could be judged: its release is not shown or not clear, or is none of ", paper->to);
		print_systems(paper->to);
	} else if (v->system < 0) {
		fputs("  Nothing could be judged: its services belong to different systems, for example to containers\n", paper->to);
	} else if (judged) {
		fputs("  No missing update found in what could be judged\n", paper->to);
	} else {
		fputs("  Nothing could be judged: there is no data for the versions that it shows\n", paper->to);
	}
}

static void print_summary(const struct paper *paper, const struct verdict *v, const struct summary *summary)
{
	if (summary->maybe)
		fprintf(paper->to, "  %sMAYBE%s     %zu more CVEs in %zu program%s that do not show enough (-v lists them)\n",
			paper->color ? colors[W_MAYBE] : "", paper->color ? PLAIN : "", summary->maybe, summary->places, summary->places > 1 ? "s" : "");
	if (!summary->any)
		print_nothing(paper, v, summary->judged);
	if (summary->fixed && (paper->verbose || !summary->any))
		fprintf(paper->to, "  %zu %sCVE%s probably fixed, if it was updated as a whole\n",
			summary->fixed, summary->any ? "more " : "", summary->fixed > 1 ? "s are" : " is");
	if (v->apart)
		fputs("  A part of it belongs to another release, for example in a container, so less of it can be judged\n", paper->to);
}

static void print_unjudged(const struct paper *paper, const struct said *const *said, size_t n_said, bool any)
{
	FILE *to = paper->to;
	size_t n = 0;

	for (size_t i = 0; i < n_said; i++) {
		char port[16];

		if (is_judged(said[i]) || *said[i]->source == '?')
			continue;
		n++;
		if (!paper->verbose && (any || n > TOO_MANY))
			continue;
		port_name(port, sizeof(port), said[i]);
		fprintf(to, "%s%s ", n > 1 ? ", " : "  Not judged: ", port);
		print_safe(to, said[i]->source);
		fputc(' ', to);
		print_safe(to, said[i]->version);
	}
	if (!n)
		return;
	if (!paper->verbose && any)
		fprintf(to, "  %zu service%s could not be judged (-v lists them)\n", n, n > 1 ? "s" : "");
	else
		fputs(n > TOO_MANY && !paper->verbose ? " and more (-v)\n" : "\n", to);
}

/* The open ports whose program did not say what it is */
static void print_unknown(const struct paper *paper, const struct host *host, const struct verdict *v)
{
	size_t n = 0;

	for (size_t i = 0; i < host->n_open; i++) {
		if (knows_port(v, host->open[i]))
			continue;
		if (n == TOO_MANY && !paper->verbose) {
			fputs(" and more (-v)", paper->to);
			break;
		}
		fprintf(paper->to, "%s%d", n++ ? ", " : "  Open, but the program is not known: ", host->open[i]);
	}
	if (n)
		fputc('\n', paper->to);
}

static void print_silent_ports(const struct paper *paper, const struct host *host)
{
	if (host->silent)
		fprintf(paper->to, "  No answer at %zu port%s: a firewall drops what comes there\n", host->silent, host->silent == 1 ? "" : "s");
	if (host->silent_udp && paper->verbose)
		fprintf(paper->to, "  No answer at %zu port%s with UDP. Closed ports often say nothing there\n", host->silent_udp, host->silent_udp == 1 ? "" : "s");
}

static void print_computer(const struct paper *paper, const struct host *host, const struct verdict *v, const struct said *const *said)
{
	struct summary summary;

	print_system(paper, v);
	if (v->system >= 0)
		print_outdated(paper, &systems[v->system]);
	summary = print_rows(paper, said, v->n);
	print_summary(paper, v, &summary);
	print_unjudged(paper, said, v->n, summary.any);
	print_unknown(paper, host, v);
	print_silent_ports(paper, host);
	if (host->unsure)
		fputs("  This file does not say whether everything was asked\n", paper->to);
	if (host->unfinished)
		print_reason(paper->to, host, paper->color);
}

void print_result(FILE *to, const struct result *result, bool color, bool verbose)
{
	struct paper paper = {to, color, verbose};
	const struct verdict *v = &result->verdict;
	const struct said **said;

	if (is_empty(result->host) && !verbose)
		return;
	print_address(&paper, result->host);
	if (!result->host->alive) {
		print_silence(&paper, result->host);
		return;
	}
	said = calloc(v->n + 1, sizeof(*said));
	if (!said)
		die("out of memory");
	for (size_t i = 0; i < v->n; i++)
		said[i] = &v->said[i];
	qsort(said, v->n, sizeof(*said), by_place);
	print_computer(&paper, result->host, v, said);
	free(said);
}

void print_totals(FILE *to, const struct totals *t)
{
	fprintf(to, "\n%zu certain, %zu likely, %zu inferred, %zu maybe", t->certain, t->likely, t->inferred, t->maybe);
	fprintf(to, " on %zu computer%s", t->alive, t->alive == 1 ? "" : "s");
	if (t->silent)
		fprintf(to, " (%zu address%s gave no answer%s)", t->silent, t->silent == 1 ? "" : "es", t->cut ? ", only the most common ports were tried there" : "");
	if (t->unknown)
		fprintf(to, ", %zu with an unknown system", t->unknown);
	if (t->unfinished)
		fprintf(to, ", %zu NOT FINISHED", t->unfinished);
	fputc('\n', to);
}
