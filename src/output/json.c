/* The JSON file for other programs (docs/output.md) */
#include "output.h"

#include <errno.h>
#include <math.h>
#include <string.h>
#include <time.h>

static const char *const small_words[] = { "certain", "likely", "inferred", "maybe", "maybe" };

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

static void write_place(FILE *to, const struct verdict *verdict)
{
	if (verdict->port)
		fprintf(to, "\"port\": %d, \"protocol\": \"%s\"", verdict->port,
			verdict->udp ? "udp" : "tcp");
	else
		fputs("\"port\": null, \"protocol\": null", to);
	fputs(", \"source_package\": ", to);
	write_words(to, package_of(verdict));
	fputs(", \"version\": ", to);
	write_words(to, *verdict->version ? verdict->version : NULL);
}

static void write_null_or(FILE *to, bool known, double seconds)
{
	if (known)
		write_time(to, seconds);
	else
		fputs("null", to);
}

static void write_rating(FILE *to, const struct fix *fix, bool knows_attacks)
{
	fputs(", \"severity\": ", to);
	write_words(to, fix->severity < SEVERITIES ? severity_word[fix->severity] : NULL);
	fputs(", \"severity_from\": ", to);
	write_words(to, fix->severity >= UNRATED ? NULL : fix->by_ubuntu ? "Ubuntu" : "CVSS");
	if (fix->cvss >= 0)
		fprintf(to, ", \"cvss\": %.1f", fix->cvss);
	else
		fputs(", \"cvss\": null", to);
	fprintf(to, ", \"exploited\": %s",
		!knows_attacks ? "null" :
		fix->exploited ? "true" :
				 "false");
}

static void write_finding(FILE *to, struct host *host, const struct verdict *verdict,
			  size_t fix_number, bool knows_attacks)
{
	const struct fix *fix = &verdict->about->fixes[fix_number];
	int word = word_of(verdict, fix_number);
	const char *protocol = !verdict->port ? "-" : verdict->udp ? "udp" : "tcp";

	fputs("{\"id\": ", to);
	write_words(to, words(&host->pool, "%s/%d/%s/%s/%s", host->ip, verdict->port, protocol,
			      package_of(verdict), fix->cve));
	fputs(", \"host\": ", to);
	write_words(to, host->ip);
	fputs(", ", to);
	write_place(to, verdict);
	fputs(", \"cve\": ", to);
	write_words(to, fix->cve);
	fprintf(to, ", \"certainty\": \"%s\", \"probably_fixed\": %s, \"fixed_in\": ",
		small_words[word], word == W_FIXED ? "true" : "false");
	write_words(to, fix->version);
	write_rating(to, fix, knows_attacks);
	fputs(", \"link\": ", to);
	write_words(to, words(&host->pool, "%s%s", link_of(verdict), fix->cve));
	fputs("}", to);
}

/* The system of a computer, and when it was last updated */
static void write_system(FILE *to, const struct report *report)
{
	fputs(", \"system\": ", to);
	write_words(to, report->system >= 0 ? systems[report->system].name : NULL);
	fputs(", \"free_updates_until\": ", to);
	write_words(to, report->system >= 0 ? systems[report->system].until : NULL);
	fputs(", \"updated_after\": ", to);
	write_null_or(to, report->has_span, report->from);
	fputs(", \"updated_before\": ", to);
	write_null_or(to, report->has_span && report->to < INFINITY, report->to);
	fprintf(to, ", \"mixed\": %s", report->apart || report->torn ? "true" : "false");
}

static void write_ports(FILE *to, const struct host *host, const struct report *report)
{
	size_t n = 0;

	fprintf(to, ", \"silent_ports\": %zu, \"silent_udp_ports\": %zu, \"untried_ports\": %zu",
		host->silent, host->silent_udp, host->untried);
	fputs(", \"open_ports\": [", to);
	for (size_t i = 0; i < host->n_open; i++)
		fprintf(to, "%s%d", i ? ", " : "", host->open[i]);
	fputs("], \"unknown_ports\": [", to);
	for (size_t i = 0; i < host->n_open; i++)
		if (!knows_port(report, host->open[i]))
			fprintf(to, "%s%d", n++ ? ", " : "", host->open[i]);
	fputs("]", to);
}

static void write_services(FILE *to, const struct report *report)
{
	size_t n = 0;

	fputs(", \"services\": [", to);
	for (size_t i = 0; i < report->n; i++) {
		const struct verdict *verdict = &report->verdicts[i];

		if (*verdict->source == '?')
			continue;
		fputs(n++ ? ", {" : "{", to);
		write_place(to, verdict);
		fprintf(to, ", \"judged\": %s, \"maybe_behind\": %s}",
			is_judged(verdict) ? "true" : "false", verdict->through ? "true" : "false");
	}
	fputs("]", to);
}

static void write_computer(FILE *to, const struct host *host, const struct report *report)
{
	fputs("{\"host\": ", to);
	write_words(to, host->ip);
	fputs(", \"name\": ", to);
	write_words(to, host->name && strcmp(host->name, host->ip) ? host->name : NULL);
	fprintf(to, ", \"answered\": %s", host->alive ? "true" : "false");
	write_system(to, report);
	fprintf(to, ", \"finished\": %s, \"not_finished_because\": ",
		host->unfinished ? "false" :
		host->unsure	 ? "null" :
				   "true");
	write_words(to, host->unfinished);
	write_ports(to, host, report);
	write_services(to, report);
	fputs("}", to);
}

/* "findings": how many there are so far; "number": how many computers were written before this one
 */
void write_json_result(FILE *to, FILE *hosts, const struct result *result, size_t *findings,
		       size_t number, bool knows_attacks)
{
	const struct report *report = &result->report;

	for (size_t i = 0; i < report->n; i++) {
		const struct verdict *verdict = &report->verdicts[i];

		for (size_t f = 0; verdict->about && f < verdict->about->n_fixes; f++) {
			if (word_of(verdict, f) < 0)
				continue;
			fputs((*findings)++ ? ",\n" : "\n", to);
			write_finding(to, result->host, verdict, f, knows_attacks);
		}
	}
	fputs(number ? ",\n" : "\n", hosts);
	write_computer(hosts, result->host, report);
}

void write_json_end(FILE *to, FILE *hosts, bool complete)
{
	char piece[8192];
	size_t n;

	fputs("\n],\n\"hosts\": [", to);
	if (fflush(hosts) || ferror(hosts) || fseek(hosts, 0, SEEK_SET))
		/* then the result would lack computers */
		die("cannot write the temporary file: %s", strerror(errno));
	while ((n = fread(piece, 1, sizeof(piece), hosts)) > 0)
		fwrite(piece, 1, n, to);
	if (ferror(hosts))
		die("cannot read the temporary file: %s", strerror(errno));
	fprintf(to, "\n],\n\"complete\": %s\n}\n", complete ? "true" : "false");
}
