/* Prints everything that the rules tell about saved answers, for same.py
 *
 *   tests/dump PATCHES RAW.json... */
#include "../src/grelvox.h"

#include <stdlib.h>
#include <string.h>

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

static void print_level(struct pool *pool, const struct said *said, const char *name, int level, int guess)
{
	struct list out = {take(pool, (said->about ? said->about->n_fixes : 0) * sizeof(char *) + 1), 0};

	for (size_t i = 0; said->about && i < said->about->n_fixes; i++)
		if (level ? said->level[i] == level : said->guess[i] == guess)
			out.in[out.n++] = said->about->fixes[i].cve;
	print_list(name, out);
}

int main(int argc, char **argv)
{
	static const char *const kinds[] = {"none", "upstream", "exact", "unlisted", "foreign", "unsure", "release"};
	struct data data = {0};

	check_rules();
	if (argc < 3)
		return 2;
	load_data(&data, argv[1]);
	for (int file = 2; file < argc; file++) {
		struct pool pool = {0};
		size_t n;
		struct answer *all = read_answers_file(&pool, argv[file], &n);
		bool *used = take(&pool, n + 1);

		printf("== %s\n", argv[file]);
		for (size_t i = 0; i < n; i++) {
			struct answer *mine = take(&pool, n * sizeof(*mine));
			struct pool own = {0};
			struct verdict v;
			size_t n_mine = 0;

			if (used[i])
				continue;
			for (size_t k = i; k < n; k++)
				if (!strcmp(all[k].ip, all[i].ip)) {
					mine[n_mine++] = all[k];
					used[k] = true;
				}
			v = see(&own, &data, mine, n_mine);
			for (size_t k = 0; k < v.n; k++) {
				struct said *s = &v.said[k];

				printf("%s %d %s %s %s [%s] %s%s", all[i].ip, s->port, s->source, s->system < 0 ? "-" : system_code[s->system], kinds[s->kind], s->version, s->how ? s->how : "-", s->through ? " through" : "");
				print_level(&own, s, "certain", CERTAIN, 0);
				print_level(&own, s, "likely", LIKELY, 0);
				print_level(&own, s, "maybe", MAYBE, 0);
				print_level(&own, s, "guess", 0, GUESS_MISSING);
				print_level(&own, s, "fixed", 0, GUESS_FIXED);
				print_list("group", s->group);
				putchar('\n');
			}
			drop(&own);
		}
		drop(&pool);
	}
	drop(&data.pool);
	return 0;
}
