/* Gives kept answers of healthy computers to the part of the program that decides whether a server
 * broke off, refused or no longer answers. None of them did. What needs a clock or several
 * questions is not looked at here: see tests/net.py.
 *
 *   tests/replay raw.json... */
#include "../src/net/net.h"

#include <string.h>

/* These did, and the lab knows it. */
static bool is_known(const struct answer *answer, struct bytes got)
{
	/* INN turns strangers away, and everybody while the computer has too much to do */
	return answer->port == 119 &&
	       (starts_with(got.p, "502 ") || starts_with(got.p, "400 load at "));
}

static size_t look(struct pool *pool, const struct answer *answer, const struct question *question,
		   size_t *parts)
{
	size_t part = 0, bad = 0;
	bool spoke = false;

	for (size_t i = 0; i < question->n && part < answer->n; i++) {
		const struct step *step = &question->steps[i];
		struct heard heard = { .flows = false };
		const char *fault;
		bool greets = step->kind == WAIT;

		if (step->kind == AGAIN) {
			spoke = false;
			continue;
		}
		heard.text = answer->parts[part++];
		if (step->kind == TLS || step->kind == ANONYMOUS_TLS)
			continue;
		(*parts)++;
		heard.half = heard.text.n &&
			     is_half(pool, heard.text,
				     starts_with(step->data.p ? step->data.p : "", "HEAD "),
				     greets);
		fault = fault_of(answer->port, question, i, &heard, spoke);
		if (!fault && greets && !heard.text.n && answer->port != 6667 &&
		    i + 1 < question->n)
			fault = "would get no more questions";
		spoke = spoke || heard.text.n;
		if (fault && is_known(answer, heard.text))
			break; /* the program asks no more */
		if (fault) {
			printf("WRONG %s port %d %s, step %zu: %s\n", answer->ip, answer->port,
			       question->name, i + 1, fault);
			bad++;
		}
	}
	return bad;
}

/* What servers say when they turn a visitor away or break off, and what only looks like it.
 * "fault": NULL if all is well. */
static size_t look_at_made_up(void)
{
	static const struct {
		int port;
		const char *question;
		size_t step;
		const char *got, *fault;
		bool flows, spoke;
	} tries[] = {
#define OK "HTTP/1.1 200 OK\r\n"
#define REFUSES "turns us away"
#define HALF "stopped in the middle of an answer"
		{ 6379, "info", 0, "-ERR max number of clients reached\r\n", REFUSES, false,
		  false },
		{ 6379, "info", 0, "-DENIED Redis is running in protected mode\r\n", REFUSES, false,
		  false },
		{ 6379, "info", 0, "-NOAUTH Authentication required.\r\n", NULL, false, false },
		{ 11211, "version", 0, "ERROR Too many open connections\r\n", REFUSES, false,
		  false },
		{ 3306, NULL, 0, "xHost '192.0.2.9' is not allowed to connect to this MySQL server",
		  REFUSES, false, false },
		{ 11211, "version", 0, "ERROR too many connections\r\n", REFUSES, false, false },
		{ 6667, NULL, 0,
		  "ERROR :Connection refused, too many connections from your IP address!\r\n",
		  REFUSES, false, false },
		{ 6667, NULL, 0,
		  "ERROR :Your host is trying to (re)connect too fast -- throttled\r\n", REFUSES,
		  false, false },
		{ 6667, NULL, 0, "", NULL, false, true },
		{ 2121, "banner", 0, "220-hello\r\n421 all lines are busy\r\n", REFUSES, false,
		  false },
		{ 2121, "banner", 0, "220 ready\r\n", NULL, false, false },
		{ 2121, "banner", 1, "", "no longer answers", false, true },
		{ 80, "http /", 0, "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", NULL,
		  false, false },
		{ 80, "http /", 0, "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", NULL,
		  false, false },
		{ 80, "http /", 0, OK "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n000;x=1\r\n\r\n",
		  NULL, false, false },
		{ 80, "http /", 0, OK "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n", HALF, false,
		  false },
		{ 80, "http /", 0, OK "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n", TOO_LONG,
		  true, false },
		{ 80, "http /", 0, OK "Content-Length: 50\r\n\r\nhello", HALF, false, false },
		{ 80, "http /", 0, "HTTP/1.1 429 Too Many Requests\r\n\r\n", REFUSES, false,
		  false },
	};
	struct pool pool = { 0 };
	size_t bad = 0;

	for (size_t t = 0; t < sizeof(tries) / sizeof(*tries); t++) {
		struct questions questions = questions_for(&pool, "192.0.2.1", tries[t].port);
		struct bytes got = bytes(tries[t].got);
		const char *fault = "has no such question";

		for (size_t q = 0; q < questions.n; q++)
			if (!tries[t].question ||
			    !strcmp(questions.in[q].name, tries[t].question)) {
				bool greets = questions.in[q].steps[tries[t].step].kind == WAIT;

				struct heard heard = { got,
						       got.n && is_half(&pool, got, false, greets),
						       tries[t].flows };

				fault = fault_of(tries[t].port, &questions.in[q], tries[t].step,
						 &heard, tries[t].spoke);
				break;
			}
		if (fault != tries[t].fault &&
		    (!fault || !tries[t].fault || strcmp(fault, tries[t].fault))) {
			printf("WRONG port %d, %.60s: %s\n", tries[t].port, tries[t].got,
			       fault ? fault : "no fault");
			bad++;
		}
	}
	{
		struct text page = { .pool = &pool }, flood = { .pool = &pool };
		struct questions web = questions_for(&pool, "192.0.2.1", 80),
				 talk = questions_for(&pool, "192.0.2.1", 21);

		put_words(&page, OK "Content-Length: 1200000\r\n\r\n");
		while (page.n < ANSWER_LIMIT)
			put_words(&page, "a healthy page that is only long\n");
		while (flood.n < ANSWER_LIMIT)
			put_words(&flood, "220-again and again\r\n");
		if (fault_of(80, &web.in[0], 0, &(struct heard){ { page.p, page.n }, .half = true },
			     false)) {
			puts("WRONG a long page is a fault");
			bad++;
		}
		for (size_t q = 0; q < web.n; q++)
			if (!strcmp(web.in[q].name, "http /")) {
				struct question metrics = web.in[q];

				metrics.name = "http /metrics";
				if (fault_of(80, &web.in[q], 0,
					     &(struct heard){ { page.p, 70000 }, true, true },
					     false) ||
				    !fault_of(80, &web.in[q], 0,
					      &(struct heard){ { page.p, 60000 }, true, true },
					      false) ||
				    !fault_of(80, &metrics, 0,
					      &(struct heard){ { page.p, 70000 }, true, true },
					      false)) {
					puts("WRONG how much of a slow page is enough");
					bad++;
				}
			}
		if (!fault_of(21, &talk.in[0], 0,
			      &(struct heard){ { flood.p, flood.n }, .half = true }, false)) {
			puts("WRONG a greeting without an end is no fault");
			bad++;
		}
	}
	drop(&pool);
	return bad;
}

int main(int argc, char **argv)
{
	size_t parts = 0, bad = look_at_made_up();

	for (int f = 1; f < argc; f++) {
		struct pool pool = { 0 };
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
	return bad || (argc > 1 && parts < 1000);
}
