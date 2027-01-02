/* One question: to ask it step by step, and to see whether the server still wants to talk */
#include "net.h"

#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define IRC 6667
#define PAGE_ENOUGH 65536 /* of a page, no more is looked at, but for a list of metrics */

/* One question, and what came of it so far */
struct talk {
	struct pool *pool;
	const char *ip;
	int port;
	const struct question *question;
	const struct options *options;
	struct answer *answer;
	struct line line;
	bool spoke, ever; /* something came on this connection, on any of them */
	const char *trouble; /* NULL, or why the port gets no more questions */
};

/* A service that is full or blocks us says so. */
static bool refuses(struct bytes answer)
{
	struct bytes page = { answer.p, answer.n < 20000 ? answer.n : 20000 };
	struct bytes start = { answer.p, answer.n < 300 ? answer.n : 300 };

	return has("(?i)\\AHTTP/1\\.[01] 403 .*(?:crowdsec|too many requests|"
		   "(?:been|are|is) (?:temporarily )?(?:banned|blocked))",
		   page) ||
	       has("\\A(?:Not allowed at this time|Exceeded MaxStartups|421[ -]|HTTP/1\\.[01] 429 |"
		   "-DENIED |-ERR max number of clients)|"
		   "is blocked because of many connection errors|is not allowed to connect to this |"
		   "(?i:too many (?:open )?connections|too many security failures|"
		   "max connections \\(\\d+\\) reached)",
		   start);
}

/* Whether the server greets and then answers each line */
bool is_talk(const struct question *question)
{
	size_t i = 0;

	while (i < question->n &&
	       (question->steps[i].kind == TLS || question->steps[i].kind == ANONYMOUS_TLS))
		i++;
	return i < question->n && question->steps[i].kind == WAIT;
}

/* An IRC server can be silent while it looks for the name of the visitor, and nobody has to answer
 * the last words. */
static bool may_end(int port, const struct question *question, size_t i)
{
	return !is_talk(question) || i + 1 >= question->n || port == IRC;
}

/* NULL, or what is wrong with the answer to step "i". "spoke": something came
 * before, on this connection or for a greeting on the one before. */
const char *fault_of(int port, const struct question *question, size_t i, const struct heard *heard,
		     bool spoke)
{
	struct bytes got = heard->text;
	struct match match;

	if (refuses(got) || (question->steps[i].kind == WAIT &&
			     has("\\A(?:[45]\\d\\d[ -]|\\* BYE|-ERR)|\\n(?:421|554)[ -]", got)))
		return "turns us away";
	if (port == IRC && i + 1 < question->n && has("(?:\\A|\\n)ERROR ", got))
		return "turns us away";
	if (stop_all)
		return NULL;
	if ((got.n >= ANSWER_LIMIT || (heard->half && heard->flows)) && got.n &&
	    starts_with(got.p, "HTTP/") && find("\\r?\\n\\r?\\n", got, 0, &match))
		return got.n > PAGE_ENOUGH && strcmp(question->name, "http /metrics") &&
				       (i + 1 == question->n ||
					question->steps[i + 1].kind == AGAIN) ?
			       NULL :
			       TOO_LONG;
	if (got.n >= ANSWER_LIMIT)
		return "sends too much";
	if (heard->half)
		return spoke && is_talk(question) && i + 1 == question->n ?
			       NULL :
			       "stopped in the middle of an answer";
	return !got.n && spoke && !may_end(port, question, i) ? "no longer answers" : NULL;
}

static bool connect_again(struct talk *t)
{
	int error;

	hang_up(&t->line);
	t->spoke = false;
	t->line.fd = dial(t->ip, t->port, t->options, &error);
	if (t->line.fd >= 0)
		return true;
	t->answer->closed = -1; /* the first answers still count */
	t->trouble = "stopped answering";
	return false;
}

static bool encrypt(struct talk *t, bool anonymous)
{
	bool good;

	t->answer->parts[t->answer->n++] = start_tls(t->pool, &t->line, anonymous, &good);
	if (!good && stop_all) /* not the server broke it off */
		t->answer->n--;
	return good;
}

/* Sends what step "i" says */
static bool send_step(struct talk *t, size_t i, struct bytes data)
{
	if (!data.p)
		return false;
	if (send_all(&t->line, data))
		return true;
	if (!t->answer->n)
		t->trouble = t->answer->error = "broke the connection off";
	else if (!may_end(t->port, t->question, i))
		t->trouble = "no longer answers";
	return false;
}

/* Takes the answer to step "i" */
static bool hear(struct talk *t, size_t i, bool only_head)
{
	const struct step *step = &t->question->steps[i],
			  *next = i + 1 < t->question->n ? step + 1 : NULL;
	bool greets = step->kind == WAIT;
	struct heard heard = listen_to(t->pool, &t->line, only_head, greets);

	t->trouble = fault_of(t->port, t->question, i, &heard, t->spoke || (greets && t->ever));
	t->spoke = t->spoke || heard.text.n;
	t->ever = t->ever || heard.text.n;
	if (heard.half && !refuses(heard.text))
		heard.text = before_break(heard.text, greets);
	t->answer->parts[t->answer->n++] = heard.text;
	if (t->trouble || (heard.half && !(next && next->kind == AGAIN)))
		return false;
	/* Who speaks before the greeting looks like a sender of spam. Only IRC waits for the
	 * visitor. */
	return !greets || heard.text.n || t->port == IRC;
}

/* Whether the next step can follow */
static bool take_step(struct talk *t, size_t i)
{
	const struct step *step = &t->question->steps[i];
	struct bytes data = step->data;

	switch (step->kind) {
	case AGAIN:
		return connect_again(t);
	case TLS:
	case ANONYMOUS_TLS:
		return encrypt(t, step->kind == ANONYMOUS_TLS);
	case WAIT:
		return hear(t, i, false);
	case BUILD:
		data = step->build(t->pool, t->ip, t->answer->parts, t->answer->n);
		break;
	case SEND:
		break;
	}
	return send_step(t, i, data) && hear(t, i, data.n > 5 && !memcmp(data.p, "HEAD ", 5));
}

/* Whether the server hung up by itself: 1 or 0, or -1 if nobody looked */
static int has_closed(const struct line *line)
{
	char one;

	if (line->ssl)
		return -1;
	return line->fd >= 0 && ready(line->fd, POLLIN, now() + 0.1) && !recv(line->fd, &one, 1, 0);
}

/* "fd" is a connection that is ready, or -1. NULL, or why the port gets no more questions. */
const char *ask(struct pool *pool, const char *ip, int port, const struct question *question,
		int fd, const struct options *options, struct answer *out)
{
	struct talk talk = { .pool = pool,
			     .ip = ip,
			     .port = port,
			     .question = question,
			     .options = options,
			     .answer = out,
			     .line = { fd, NULL } };
	int error = 0;

	*out = (struct answer){ .ip = ip,
				.port = port,
				.question = question->name,
				.time = time(NULL),
				.parts = take(pool, (question->n + 1) * sizeof(*out->parts)) };
	if (fd < 0)
		talk.line.fd = dial(ip, port, options, &error);
	if (talk.line.fd < 0) {
		out->error = words(pool, "%s", strerror(error));
		return "stopped answering";
	}
	out->has_closed = true;
	for (size_t i = 0; i < question->n && !stop_all; i++)
		if (!take_step(&talk, i))
			break;
	if (!out->closed)
		out->closed = has_closed(&talk.line);
	hang_up(&talk.line);
	return talk.trouble;
}
