/* What people read, and the JSON file for other programs (docs/output.md) */
#include "rules.h"

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum word { W_CERTAIN, W_LIKELY, W_INFERRED, W_MAYBE, W_FIXED, WORDS_N };

static const char *const big_words[] = {"CERTAIN", "LIKELY", "INFERRED", "MAYBE", ""};
static const char *const small_words[] = {"certain", "likely", "inferred", "maybe", "maybe"};
static const char *const colors[] = {"\033[1;31m", "\033[31m", "\033[33m", "\033[2m", ""};

/* How sure it is that this fix is missing. -1: it is not missing. */
static int word_of(const struct said *said, size_t fix)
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

static bool is_judged(const struct said *said)
{
	return said->about && !said->unknown;
}

static const char *package_of(const struct said *said)
{
	return said->about ? said->about->name : said->source;
}

static void day(char *to, size_t size, double time, bool exact)
{
	time_t seconds = time > 0 && time < 1e11 ? (time_t)time : 0;
	struct tm tm;

	if (!gmtime_r(&seconds, &tm) || !(exact ? strftime(to, size, "%Y-%m-%dT%H:%M:%SZ", &tm) : strftime(to, size, "%Y-%m-%d", &tm)))
		snprintf(to, size, "?");
}

static const char *link_of(const struct said *said)
{
	return said->system >= 0 && !strcmp(systems[said->system].family, "Debian") ? "https://security-tracker.debian.org/tracker/" : "https://ubuntu.com/security/";
}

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

/* An address of a network where nobody answers. Most of them belong to no computer, so this is no fault. */
static bool is_empty(const struct host *host)
{
	return !host->alive && !host->single && (!host->unfinished || starts_with(host->unfinished, "no answer"));
}

/* Whether anything is known about the program behind an open port */
static bool is_known(const struct verdict *v, int port)
{
	port = port == 15672 ? 5672 : port == 749 ? 88 : port; /* other doors of RabbitMQ and Kerberos */
	for (size_t i = 0; i < v->n; i++)
		if (!v->said[i].udp && *v->said[i].source != '?' && v->said[i].port && plain_port(v->said[i].port) == plain_port(port))
			return true;
	return false;
}

/* Each missing fix of a package counts once for each computer, with the surest word. */
void count_result(const struct result *result, struct totals *totals)
{
	const struct verdict *v = &result->verdict;

	totals->alive += result->host->alive;
	if (is_empty(result->host)) {
		totals->silent++;
		totals->cut += result->host->untried > 0;
	} else {
		totals->unfinished += result->host->unfinished != NULL;
	}
	totals->unknown += result->host->alive && v->system < 0;
	for (size_t i = 0; i < v->n; i++) {
		const struct source *about = v->said[i].about;
		bool again = false;

		for (size_t k = 0; k < i; k++)
			again = again || v->said[k].about == about;
		for (size_t f = 0; about && !again && f < about->n_fixes; f++) {
			int word = -1;

			for (size_t k = i; k < v->n; k++) {
				int other = v->said[k].about == about ? word_of(&v->said[k], f) : -1;

				if (other >= 0 && (word < 0 || other < word))
					word = other;
			}
			totals->certain += word == W_CERTAIN;
			totals->likely += word == W_LIKELY;
			totals->inferred += word == W_INFERRED;
			totals->maybe += word == W_MAYBE;
			totals->fixed += word == W_FIXED;
		}
	}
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

void print_result(FILE *to, const struct result *result, bool color, bool verbose)
{
	const struct host *host = result->host;
	const struct verdict *v = &result->verdict;
	const struct said **said = calloc(v->n + 1, sizeof(*said));
	size_t maybe = 0, places = 0, fixed = 0;
	char from[16], end[16];
	bool any = false, open = false, judged = false;
	size_t unjudged = 0;

	if (!said)
		die("out of memory");
	if (is_empty(host) && !verbose) {
		free(said);
		return;
	}
	for (size_t i = 0; i < v->n; i++)
		said[i] = &v->said[i];
	qsort(said, v->n, sizeof(*said), by_place);
	fputs(color ? "\n\033[1m" : "\n", to);
	print_name(to, host->ip);
	fputs(color ? "\033[0m" : "", to);
	if (host->name && strcmp(host->name, host->ip)) {
		fputs(" (", to);
		print_name(to, host->name);
		fputc(')', to);
	}
	if (!host->alive) {
		if (host->unfinished && !starts_with(host->unfinished, "no answer"))
			fputs("\n", to), print_reason(to, host, color);
		else
			fputs("  ", to), print_safe(to, host->unfinished ? host->unfinished : "no answer"), fputc('\n', to);
		free(said);
		return;
	}
	fprintf(to, "  %s", v->system >= 0 ? systems[v->system].name : "system not known");
	if (v->has_span) {
		day(from, sizeof(from), v->from, false);
		if (v->to < INFINITY)
			day(end, sizeof(end), v->to, false);
		if (v->to < INFINITY && v->to < (double)time(NULL))
			fprintf(to, ", probably last updated between %s and %s", from, end);
		else
			fprintf(to, ", probably updated after %s", from);
	} else if (v->mixed) {
		fputs(", its programs are from different times", to);
	}
	fputc('\n', to);
	if (v->system >= 0) {
		const struct system *system = &systems[v->system];

		day(end, sizeof(end), (double)time(NULL), false);
		if (strcmp(system->until, end) < 0) /* then the patch data stands still too */
			fprintf(to, "  OUTDATED  %s has had no free updates since %s. Holes found later are not listed here: install a newer release%s\n", system->name, system->until,
				!strcmp(system->family, "Ubuntu") ? ", or get Ubuntu Pro" : "");
	}
	for (int word = 0; word < WORDS_N; word++)
		for (size_t i = 0; i < v->n; i++) {
			size_t n = 0, used;
			char ports[128];
			bool again = false;

			for (size_t k = 0; k < i; k++)
				again = again || is_twin(said[k], said[i]);
			if (again)
				continue;
			for (size_t f = 0; said[i]->about && f < said[i]->about->n_fixes; f++)
				n += word_of(said[i], f) == word;
			port_name(ports, sizeof(ports), said[i]);
			for (size_t k = i + 1; k < v->n; k++)
				if (is_twin(said[i], said[k]) && (used = strlen(ports)) < sizeof(ports) - 16) {
					ports[used] = ',';
					port_name(ports + used + 1, sizeof(ports) - used - 1, said[k]);
				}
			any = any || (n && word != W_FIXED);
			judged = judged || is_judged(said[i]);
			if (word == W_FIXED) {
				fixed += n;
			} else if (word == W_MAYBE && !verbose) {
				maybe += n;
				places += n > 0;
			} else if (n) {
				print_row(to, said[i], ports, word, color, verbose);
			}
		}
	if (maybe)
		fprintf(to, "  %sMAYBE%s     %zu more CVEs in %zu program%s that do not show enough (-v lists them)\n", color ? colors[W_MAYBE] : "", color ? "\033[0m" : "", maybe, places, places > 1 ? "s" : "");
	if (!any && v->system < 0 && !v->torn) {
		fputs("  Nothing could be judged: its release is not shown or not clear, or is none of ", to);
		print_systems(to);
	} else if (!any) {
		fputs(v->system < 0 ? "  Nothing could be judged: its services belong to different systems, for example to containers\n" : judged ? "  No missing update found in what could be judged\n" : "  Nothing could be judged: there is no data for the versions that it shows\n", to);
	}
	if (fixed && (verbose || !any))
		fprintf(to, "  %zu %sCVE%s probably fixed, if it was updated as a whole\n", fixed, any ? "more " : "", fixed > 1 ? "s are" : " is");
	if (v->apart)
		fputs("  A part of it belongs to another release, for example in a container, so less of it can be judged\n", to);
	for (size_t i = 0; i < v->n; i++) {
		char port[16];

		if (is_judged(said[i]) || *said[i]->source == '?')
			continue;
		unjudged++;
		if (!verbose && (any || unjudged > 20))
			continue;
		port_name(port, sizeof(port), said[i]);
		fprintf(to, "%s%s ", unjudged > 1 ? ", " : "  Not judged: ", port);
		print_safe(to, said[i]->source);
		fputc(' ', to);
		print_safe(to, said[i]->version);
	}
	if (unjudged && !verbose && any)
		fprintf(to, "  %zu service%s could not be judged (-v lists them)\n", unjudged, unjudged > 1 ? "s" : "");
	else if (unjudged)
		fputs(unjudged > 20 && !verbose ? " and more (-v)\n" : "\n", to);
	for (size_t i = 0, n = 0; i < host->n_open; i++)
		if (!is_known(v, host->open[i])) {
			open = true;
			if (n == 20 && !verbose) {
				fputs(" and more (-v)", to);
				break;
			}
			fprintf(to, "%s%d", n++ ? ", " : "  Open, but the program is not known: ", host->open[i]);
		}
	if (open)
		fputc('\n', to);
	if (host->silent)
		fprintf(to, "  No answer at %zu port%s: a firewall drops what comes there\n", host->silent, host->silent == 1 ? "" : "s");
	if (host->silent_udp && verbose)
		fprintf(to, "  No answer at %zu port%s with UDP. Closed ports often say nothing there\n", host->silent_udp, host->silent_udp == 1 ? "" : "s");
	if (host->unsure)
		fputs("  This file does not say whether everything was asked\n", to);
	if (host->unfinished)
		print_reason(to, host, color);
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

/* ---- JSON ---- */

static void write_time(FILE *to, double seconds)
{
	char out[32];

	day(out, sizeof(out), seconds, true);
	fprintf(to, "\"%s\"", out);
}

void write_json_start(FILE *to, const char *data_date, int level)
{
	fputs("{\n\"format\": 1,\n\"program\": \"grelvox " VERSION "\",\n\"started\": ", to);
	write_time(to, (double)time(NULL));
	fputs(",\n\"data_date\": ", to);
	write_words(to, data_date);
	if (level)
		fprintf(to, ",\n\"level\": %d", level);
	else
		fputs(",\n\"level\": null", to);
	fputs(",\n\"findings\": [", to);
}

static void write_place(FILE *to, const struct said *said)
{
	if (said->port)
		fprintf(to, "\"port\": %d, \"protocol\": \"%s\"", said->port, said->udp ? "udp" : "tcp");
	else
		fputs("\"port\": null, \"protocol\": null", to);
	fputs(", \"source_package\": ", to);
	write_words(to, package_of(said));
	fputs(", \"version\": ", to);
	write_words(to, *said->version ? said->version : NULL);
}

void write_json_result(FILE *to, FILE *hosts, const struct result *result, size_t *findings, size_t number, bool knows_attacks)
{
	const struct host *host = result->host;
	const struct verdict *v = &result->verdict;
	struct pool *pool = &result->host->pool;
	size_t n = 0;

	for (size_t i = 0; i < v->n; i++) {
		const struct said *said = &v->said[i];

		for (size_t f = 0; said->about && f < said->about->n_fixes; f++) {
			const struct fix *fix = &said->about->fixes[f];
			int word = word_of(said, f);

			if (word < 0)
				continue;
			fputs((*findings)++ ? ",\n{\"id\": " : "\n{\"id\": ", to);
			write_words(to, words(pool, "%s/%d/%s/%s/%s", host->ip, said->port, said->port ? said->udp ? "udp" : "tcp" : "-", package_of(said), fix->cve));
			fputs(", \"host\": ", to);
			write_words(to, host->ip);
			fputs(", ", to);
			write_place(to, said);
			fputs(", \"cve\": ", to);
			write_words(to, fix->cve);
			fprintf(to, ", \"certainty\": \"%s\", \"probably_fixed\": %s, \"fixed_in\": ", small_words[word], word == W_FIXED ? "true" : "false");
			write_words(to, fix->version);
			fputs(", \"severity\": ", to);
			write_words(to, fix->severity < SEVERITIES ? severity_word[fix->severity] : NULL);
			fputs(", \"severity_from\": ", to);
			write_words(to, fix->severity >= UNRATED ? NULL : fix->by_ubuntu ? "Ubuntu" : "CVSS");
			if (fix->cvss >= 0)
				fprintf(to, ", \"cvss\": %.1f", fix->cvss);
			else
				fputs(", \"cvss\": null", to);
			fprintf(to, ", \"exploited\": %s", !knows_attacks ? "null" : fix->exploited ? "true" : "false");
			fputs(", \"link\": ", to);
			write_words(to, words(pool, "%s%s", link_of(said), fix->cve));
			fputs("}", to);
		}
	}
	fprintf(hosts, "%s{\"host\": ", number ? ",\n" : "\n");
	write_words(hosts, host->ip);
	fputs(", \"name\": ", hosts);
	write_words(hosts, host->name && strcmp(host->name, host->ip) ? host->name : NULL);
	fprintf(hosts, ", \"answered\": %s, \"system\": ", host->alive ? "true" : "false");
	write_words(hosts, v->system >= 0 ? systems[v->system].name : NULL);
	fputs(", \"free_updates_until\": ", hosts);
	write_words(hosts, v->system >= 0 ? systems[v->system].until : NULL);
	fputs(", \"updated_after\": ", hosts);
	if (v->has_span)
		write_time(hosts, v->from);
	else
		fputs("null", hosts);
	fputs(", \"updated_before\": ", hosts);
	if (v->has_span && v->to < INFINITY)
		write_time(hosts, v->to);
	else
		fputs("null", hosts);
	fprintf(hosts, ", \"mixed\": %s", v->apart || v->torn ? "true" : "false");
	fprintf(hosts, ", \"finished\": %s, \"not_finished_because\": ", host->unfinished ? "false" : host->unsure ? "null" : "true");
	write_words(hosts, host->unfinished);
	fprintf(hosts, ", \"silent_ports\": %zu, \"silent_udp_ports\": %zu, \"untried_ports\": %zu, \"open_ports\": [", host->silent, host->silent_udp, host->untried);
	for (size_t i = 0; i < host->n_open; i++)
		fprintf(hosts, "%s%d", i ? ", " : "", host->open[i]);
	fputs("], \"unknown_ports\": [", hosts);
	for (size_t i = 0, k = 0; i < host->n_open; i++)
		if (!is_known(v, host->open[i]))
			fprintf(hosts, "%s%d", k++ ? ", " : "", host->open[i]);
	fputs("]", hosts);
	fputs(", \"services\": [", hosts);
	for (size_t i = 0; i < v->n; i++) {
		const struct said *said = &v->said[i];

		if (*said->source == '?')
			continue;
		fputs(n++ ? ", {" : "{", hosts);
		write_place(hosts, said);
		fprintf(hosts, ", \"judged\": %s, \"maybe_behind\": %s}", is_judged(said) ? "true" : "false", said->through ? "true" : "false");
	}
	fputs("]}", hosts);
}

void write_json_end(FILE *to, FILE *hosts, bool complete)
{
	char piece[8192];
	size_t n;

	fputs("\n],\n\"hosts\": [", to);
	if (fflush(hosts) || ferror(hosts) || fseek(hosts, 0, SEEK_SET))
		die("cannot write the temporary file: %s", strerror(errno)); /* then the result would lack computers */
	while ((n = fread(piece, 1, sizeof(piece), hosts)) > 0)
		fwrite(piece, 1, n, to);
	if (ferror(hosts))
		die("cannot read the temporary file: %s", strerror(errno));
	fprintf(to, "\n],\n\"complete\": %s\n}\n", complete ? "true" : "false");
}
