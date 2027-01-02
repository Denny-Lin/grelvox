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
		const struct json *from = &all->in[i], *port = at(from, "port"),
				  *time = at(from, "time"), *closed = at(from, "closed"),
				  *parts = at(from, "answers");
		const char *kind = words_at(from, "kind"), *ip = words_at(from, "ip"),
			   *question = words_at(from, "question");
		struct answer *to = &out[*n];

		if (ip && kind && !strcmp(kind, "host")) {
			out[(*n)++] = (struct answer){
				.ip = ip, .question = "", .closed = -1, .host = from
			};
			continue;
		}
		if (!ip || !kind || !question || !port || port->kind != NUMBER ||
		    port->number < 1 || port->number > 65535)
			die("%s: entry %zu is not an answer", path, i + 1);
		*to = (struct answer){ .ip = ip,
				       .port = (int)port->number,
				       .udp = !strcmp(kind, "udp"),
				       .question = question,
				       .error = words_at(from, "error"),
				       .closed = -1 };
		to->time = time_of(time);
		to->has_closed = closed != NULL;
		if (closed && closed->kind == BOOLEAN)
			to->closed = closed->number != 0;
		if (parts && parts->kind == LIST) {
			to->parts = take(pool, parts->n * sizeof(*to->parts));
			for (size_t k = 0; k < parts->n; k++)
				if (parts->in[k].kind == WORDS)
					to->parts[to->n++] = unbase64(pool, parts->in[k].words.p,
								      parts->in[k].words.n);
		}
		(*n)++;
	}
	return out;
}

void write_answer(FILE *to, const struct answer *answer, bool first)
{
	struct pool pool = { 0 };

	fputs(first ? "[\n{\"ip\": " : ",\n{\"ip\": ", to);
	write_words(to, answer->ip);
	fprintf(to, ", \"port\": %d, \"kind\": \"%s\", \"question\": ", answer->port,
		answer->udp ? "udp" : "tcp");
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
			fprintf(to, ", \"closed\": %s",
				answer->closed < 0 ? "null" :
				answer->closed	   ? "true" :
						     "false");
	}
	fputs("}", to);
	drop(&pool);
}

/* One entry of another kind for each computer, so that --recheck still knows what was not asked */
void write_host(FILE *to, const struct host *host, bool first)
{
	fputs(first ? "[\n{\"ip\": " : ",\n{\"ip\": ", to);
	write_words(to, host->ip);
	fputs(", \"port\": 0, \"kind\": \"host\", \"question\": \"\", \"answers\": [], \"name\": ",
	      to);
	write_words(to, host->name);
	fprintf(to,
		", \"level\": %d, \"answered\": %s, \"single\": %s, \"unsure\": %s, \"silent\": %zu, \"silent_udp\": %zu, \"untried\": %zu, \"unfinished\": ",
		host->level, host->alive ? "true" : "false", host->single ? "true" : "false",
		host->unsure ? "true" : "false", host->silent, host->silent_udp, host->untried);
	write_words(to, host->unfinished);
	fputs(", \"open\": [", to);
	for (size_t i = 0; i < host->n_open; i++)
		fprintf(to, "%s%d", i ? ", " : "", host->open[i]);
	fputs("]}", to);
}

static size_t count_at(const struct json *from, const char *name)
{
	const struct json *number = at(from, name);

	return number && number->kind == NUMBER && number->number > 0 && number->number < 1e6 ?
		       (size_t)number->number :
		       0;
}

void read_host(struct host *host, const struct json *from)
{
	const struct json *answered = at(from, "answered"), *single = at(from, "single"),
			  *open = at(from, "open"), *unsure = at(from, "unsure");

	host->name = words_at(from, "name");
	host->unfinished = words_at(from, "unfinished");
	host->alive = host->alive ||
		      (answered && answered->kind == BOOLEAN && answered->number != 0);
	host->single = single && single->kind == BOOLEAN && single->number != 0;
	host->silent = count_at(from, "silent");
	host->untried = count_at(from, "untried");
	host->silent_udp = count_at(from, "silent_udp");
	host->level = (int)count_at(from, "level");
	host->unsure = unsure && unsure->kind == BOOLEAN && unsure->number != 0;
	if (!open || open->kind != LIST)
		return;
	host->open = take(&host->pool, open->n * sizeof(*host->open));
	host->n_open = 0;
	for (size_t i = 0; i < open->n; i++)
		if (open->in[i].kind == NUMBER && open->in[i].number >= 1 &&
		    open->in[i].number <= 65535)
			host->open[host->n_open++] = (int)open->in[i].number;
}
