/* Reads and writes the file with the raw answers: a JSON list, one entry for each question */
#include "grelvox.h"

#include <string.h>

/* All answers stay in the order of the file. */
struct answer *read_answers_file(struct pool *pool, const char *path, size_t *n)
{
	const char *why = NULL;
	struct json *all = read_json(pool, read_file(pool, path), &why);
	struct answer *out;

	if (!all || all->kind != LIST)
		die("%s: %s", path, all ? "not a list of answers" : why);
	out = take(pool, all->n * sizeof(*out));
	*n = 0;
	for (size_t i = 0; i < all->n; i++) {
		const struct json *from = &all->in[i], *port = at(from, "port"), *time = at(from, "time"), *closed = at(from, "closed"), *parts = at(from, "answers");
		const char *kind = words_at(from, "kind"), *ip = words_at(from, "ip"), *question = words_at(from, "question");
		struct answer *to = &out[*n];

		if (!ip || !kind || !question || !port || port->kind != NUMBER || port->number < 1 || port->number > 65535)
			die("%s: entry %zu is not an answer", path, i + 1);
		*to = (struct answer){.ip = ip, .port = (int)port->number, .udp = !strcmp(kind, "udp"), .question = question, .error = words_at(from, "error"), .closed = -1};
		if (time && time->kind == NUMBER)
			to->time = (int64_t)time->number;
		to->has_closed = closed != NULL;
		if (closed && closed->kind == BOOLEAN)
			to->closed = closed->number != 0;
		if (parts && parts->kind == LIST) {
			to->parts = take(pool, parts->n * sizeof(*to->parts));
			for (size_t k = 0; k < parts->n; k++)
				if (parts->in[k].kind == WORDS)
					to->parts[to->n++] = unbase64(pool, parts->in[k].words.p, parts->in[k].words.n);
		}
		(*n)++;
	}
	return out;
}

void write_answer(FILE *to, const struct answer *answer, bool first)
{
	struct pool pool = {0};

	fputs(first ? "[\n{\"ip\": " : ",\n{\"ip\": ", to);
	write_words(to, answer->ip);
	fprintf(to, ", \"port\": %d, \"kind\": \"%s\", \"question\": ", answer->port, answer->udp ? "udp" : "tcp");
	write_words(to, answer->question);
	if (answer->time)
		fprintf(to, ", \"time\": %lld", (long long)answer->time);
	if (answer->error) {
		fputs(", \"error\": ", to);
		write_words(to, answer->error);
	} else {
		fputs(", \"answers\": [", to);
		for (size_t i = 0; i < answer->n; i++)
			fprintf(to, "%s\"%s\"", i ? ", " : "", base64(&pool, answer->parts[i]).p);
		fputs("]", to);
		if (answer->has_closed)
			fprintf(to, ", \"closed\": %s", answer->closed < 0 ? "null" : answer->closed ? "true" : "false");
	}
	fputs("}", to);
	drop(&pool);
}
