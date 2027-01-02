/* Prints everything that the rules tell about saved answers, for same.py, or what the files of the
 * systems mean to the program, for releases.py
 *
 *   tests/dump PATCHES RAW.json...
 *   tests/dump */
#include "../src/output/output.h"
#include "../src/rules.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static int by_words(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void print_list(const char *name, struct list list)
{
	printf(" %s", name);
	if (list.n)
		qsort(list.in, list.n, sizeof(*list.in), by_words);
	for (size_t i = 0; i < list.n; i++)
		printf("%c%s", i ? ',' : '=', list.in[i]);
}

static void print_level(struct pool *pool, const struct verdict *verdict, const char *name,
			int level, int guess)
{
	struct list out = {
		take(pool, (verdict->about ? verdict->about->n_fixes : 0) * sizeof(char *) + 1), 0
	};

	for (size_t i = 0; verdict->about && i < verdict->about->n_fixes; i++)
		if (level ? verdict->level[i] == level : verdict->guess[i] == guess)
			out.in[out.n++] = verdict->about->fixes[i].cve;
	print_list(name, out);
}

/* What is said about a release in the last second of its free updates, and after it */
static void print_end(int system, double over)
{
	static const char *const versions[] = { "1.0-1", "1.0-1+esm1", "1.0-1~esm1" };
	struct verdict verdicts[2] = { { .version = NULL } };
	struct report report = { .system = system, .verdicts = verdicts, .n = 2 };

	print_outdated(stdout, &report, over - 1);
	for (size_t i = 0; i < sizeof(versions) / sizeof(*versions); i++) {
		verdicts[1].version = versions[i];
		print_outdated(stdout, &report, over);
	}
}

/* What see.py and ask.py say once more */
static void print_rules(void)
{
	for (size_t i = 0; i < n_rules; i++)
		printf("reads %s\n", rules[i].source);
	for (size_t i = 0; i < n_hints; i++)
		printf("hint %s %s %s\n", hints[i].source, hints[i].least ? hints[i].least : "-",
		       hints[i].below ? hints[i].below : "-");
	printf("others %s\n", OTHERS);
	for (size_t i = 0; i < n_usual_ports; i++)
		printf("usual tcp %d\n", usual_ports[i]);
	for (size_t i = 0; i < n_usual_udp_ports; i++)
		printf("usual udp %d\n", usual_udp_ports[i]);
}

static void print_systems(void)
{
	for (size_t i = 0; i < n_marks; i++)
		printf("rule %d %s %s\n", (int)marks[i].border, marks[i].source, marks[i].question);
	for (size_t i = 0; i < n_libraries; i++)
		printf("rule %d %s %s\n", (int)libraries[i].border, libraries[i].source,
		       libraries[i].question);
	for (int port = 1; port < 65536; port++)
		if (same_server(port) || plain_port(port) != port || main_port(port) != port)
			printf("port %d %d %d %d\n", port, same_server(port), plain_port(port),
			       main_port(port));
	print_rules();
	for (int i = 0; i < SYSTEMS; i++) {
		const struct system *s = &systems[i];
		struct tm last;
		time_t over = read_day(s->until, &last) ? timegm(&last) + 86400 : 0;

		printf("%s\n%s\n%s\n%s\n%s\n%s\n", s->name, s->family, s->number, s->code,
		       s->released, s->until);
		printf("%s\n%s\n%s\n%s\n%s\n%d\n", s->backport, s->ssh_end, s->ssh, s->mark,
		       s->greeting, s->own_postfix);
		printf("at least %zu repairs\n", s->repairs);
		print_end(i, (double)over);
		for (int k = 0; k < BORDERS; k++)
			if (s->borders[k].last)
				printf("border %d %s %s\n", k, s->borders[k].last,
				       s->borders[k].first);
	}
}

int main(int argc, char **argv)
{
	static const char *const kinds[] = { "none",	"upstream", "exact",  "unlisted",
					     "foreign", "unsure",   "release" };
	struct data data = { 0 };

	check_rules();
	if (argc < 3) {
		print_systems();
		return 0;
	}
	load_data(&data, argv[1]);
	for (int file = 2; file < argc; file++) {
		struct pool pool = { 0 };
		size_t n;
		struct answer *all = read_answers_file(&pool, argv[file], &n);
		bool *used = take(&pool, n + 1);

		printf("== %s\n", argv[file]);
		for (size_t i = 0; i < n; i++) {
			struct answer *mine = take(&pool, n * sizeof(*mine));
			struct pool own = { 0 };
			struct report report;
			size_t n_mine = 0;

			if (used[i])
				continue;
			for (size_t k = i; k < n; k++)
				if (!strcmp(all[k].ip, all[i].ip)) {
					mine[n_mine++] = all[k];
					used[k] = true;
				}
			report = see(&own, &data, mine, n_mine);
			for (size_t k = 0; k < report.n; k++) {
				struct verdict *s = &report.verdicts[k];

				printf("%s %d %s %s %s [%s] %s%s", all[i].ip, s->port, s->source,
				       s->system < 0 ? "-" : systems[s->system].code,
				       kinds[s->kind], s->version, s->how ? s->how : "-",
				       s->through ? " through" : "");
				print_level(&own, s, "certain", CERTAIN, 0);
				print_level(&own, s, "likely", LIKELY, 0);
				print_level(&own, s, "maybe", MAYBE, 0);
				print_level(&own, s, "guess", 0, GUESS_MISSING);
				print_level(&own, s, "fixed", 0, GUESS_FIXED);
				print_list("group", s->group);
				if (s->has_weak)
					print_list("weak", s->weak);
				putchar('\n');
			}
			drop(&own);
		}
		drop(&pool);
	}
	drop(&data.pool);
	return 0;
}
