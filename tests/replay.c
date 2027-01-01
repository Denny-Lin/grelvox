/* Gives kept answers of healthy computers to the part of the program that decides whether a server broke off, refused or
 * no longer answers. None of them did. What needs a clock or several questions is not looked at here: see tests/net.py.
 *
 *   tests/replay raw.json... */
#include "../src/net.c"

/* These did, and the lab knows it. */
static bool is_known(const struct answer *answer, struct bytes got)
{
	return answer->port == 119 && (starts_with(got.p, "502 ") || starts_with(got.p, "400 load at ")); /* INN, on a computer with too much to do */
}

static size_t look(struct pool *pool, const struct answer *answer, const struct question *question, size_t *parts)
{
	size_t part = 0, bad = 0;
	bool spoke = false;

	for (size_t i = 0; i < question->n && part < answer->n; i++) {
		const struct step *step = &question->steps[i];
		struct bytes got;
		const char *fault;
		bool greets = step->kind == WAIT;

		if (step->kind == AGAIN) {
			spoke = false;
			continue;
		}
		got = answer->parts[part++];
		if (step->kind == TLS || step->kind == ANONYMOUS_TLS)
			continue;
		(*parts)++;
		fault = fault_of(answer->port, question, i, got, got.n && is_half(pool, got, starts_with(step->data.p ? step->data.p : "", "HEAD "), greets), false, spoke);
		if (!fault && greets && !got.n && answer->port != 6667 && i + 1 < question->n)
			fault = "would get no more questions";
		spoke = spoke || got.n;
		if (fault && is_known(answer, got))
			break; /* the program asks no more */
		if (fault) {
			printf("WRONG %s port %d %s, step %zu: %s\n", answer->ip, answer->port, question->name, i + 1, fault);
			bad++;
		}
	}
	return bad;
}

int main(int argc, char **argv)
{
	size_t parts = 0, bad = 0;

	for (int f = 1; f < argc; f++) {
		struct pool pool = {0};
		size_t n;
		struct answer *all = read_answers_file(&pool, argv[f], &n);

		for (size_t i = 0; i < n; i++) {
			struct questions questions;

			if (all[i].udp || all[i].host || all[i].error)
				continue;
			questions = questions_for(&pool, all[i].ip, all[i].port);
			for (size_t q = 0; q < questions.n; q++)
				if (!strcmp(questions.in[q].name, all[i].question))
					bad += look(&pool, &all[i], &questions.in[q], &parts);
		}
		drop(&pool);
	}
	printf("%zu answers of healthy servers, %zu misread\n", parts, bad);
	return bad || parts < 1000;
}
