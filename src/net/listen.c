/* One answer: when it is whole, and what of it counts if it breaks off */
#include "net.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define PATIENCE 6 /* seconds */

#define SPEAKS_IN_LINES "\\A(?:SSH-|\\d{3}[ -]|\\* |\\+OK|@RSYNCD|RFB |VERSION |INFO )"

/* Whether the last line of a server that speaks in lines has no end yet, where a version can go on,
 * or whether it said that more lines follow: "220-" and not "220 " */
static bool in_a_line(struct bytes got)
{
	if (has("\\ASSH-[^\\n]*\\n", got)) /* some, such as Dropbear, go on with bytes at once */
		return false;
	return has(SPEAKS_IN_LINES, got) &&
	       (got.p[got.n - 1] != '\n' ||
		has("(?:\\A|\\n)\\d{3}-[^\\n]*\\n\\z|\\A(\\d{3})-(?!.*\\n\\1[ \\r\\n])", got));
}

/* MySQL and MariaDB greet with a packet that tells its length. */
static bool in_a_greeting(struct bytes got)
{
	const unsigned char *p = (const unsigned char *)got.p;

	return got.n > 2 && p[0] != 0xff && !p[2] && (got.n < 4 || !p[3]) &&
	       (got.n < 5 || p[4] == 10 || p[4] == 0xff) &&
	       got.n < (size_t)p[0] + ((size_t)p[1] << 8) + 4;
}

/* Whether a web answer is not whole yet. The answer to HEAD tells a length and has nothing behind
 * the head. */
static bool in_a_page(struct pool *pool, struct bytes got, bool only_head)
{
	struct match match;

	if (!got.n || memcmp(got.p, "HTTP/", got.n < 5 ? got.n : 5))
		return false;
	if (!find("\\r?\\n\\r?\\n", got, 0, &match))
		return true;
	if (only_head || has("\\AHTTP/1\\.[01] (?:1\\d\\d|204|304)\\b", got)) /* without a body */
		return false;
	{
		struct bytes head = { got.p, match.from[0] },
			     body = { got.p + match.to[0], got.n - match.to[0] };

		if (find("(?i)\\nContent-Length: *(\\d{1,9})", head, 0, &match))
			return body.n < strtoul(group(pool, head, &match, 1), NULL, 10);
		return has("(?i)\\nTransfer-Encoding: *chunked", head) &&
		       !has("(?:\\A|\\n)0+[ \\t]*(?:;[^\\n]*)?\\r\\n", body);
	}
}

/* Takes away what may go on behind the break: half a version is a wrong version. */
struct bytes before_break(struct bytes got, bool greets)
{
	struct match match;

	if (greets && in_a_greeting(got)) {
		got.n = 0;
	} else if (has(SPEAKS_IN_LINES, got) || !find("\\r?\\n\\r?\\n", got, 0, &match)) {
		while (got.n && got.p[got.n - 1] != '\n')
			got.n--;
	} else {
		while (got.n && (isalnum((unsigned char)got.p[got.n - 1]) ||
				 strchr(".+~:-_", got.p[got.n - 1])))
			got.n--;
	}
	got.p[got.n] = 0;
	return got;
}

bool is_half(struct pool *pool, struct bytes got, bool only_head, bool greets)
{
	return in_a_line(got) || in_a_page(pool, got, only_head) || (greets && in_a_greeting(got));
}

/* What comes until the other side is quiet for a moment. Where an answer is clearly not whole, it
 * waits longer. "greets": nobody has asked anything yet. */
struct heard listen_to(struct pool *pool, struct line *line, bool only_head, bool greets)
{
	struct pool mine = { 0 }; /* an answer that grows leaves its smaller copies behind */
	struct text text = { .pool = &mine };
	struct heard out = { .half = false };
	double last = now() + PATIENCE, end = last;
	char piece[8192];
	bool longer = false;

	while (now() < end && text.n < ANSWER_LIMIT && !stop_all) {
		ssize_t n = read_piece(line, piece, sizeof(piece), end);

		if (n < 0)
			continue;
		if (!n)
			break;
		put(&text, piece, (size_t)n);
		out.half = is_half(pool, (struct bytes){ text.p, text.n }, only_head, greets);
		/* Postfix can let a visitor wait for 6 seconds after the first line, to see who
		 * cannot wait */
		if (greets && out.half && !longer) {
			longer = true;
			last += 4;
		}
		end = now() + 0.7;
		if (end > last || out.half)
			end = last;
	}
	out.flows = out.half && now() >= last;
	out.text = copy(pool, text.p, text.n);
	drop(&mine);
	return out;
}
