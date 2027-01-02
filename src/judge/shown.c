/* What one answer shows by itself: programs and their versions */
#include "judge.h"

#include <ctype.h>
#include <string.h>

/* What the server itself says: of a web page only the head, for a page can be about anything. */
static struct bytes spoken_text(struct pool *pool, const struct answer *answer,
				const struct bytes *parts, size_t n)
{
	bool web = starts_with(answer->question, "http"), page = false, xml = false;
	struct text out = { .pool = pool };

	for (size_t i = 0; i < n; i++) {
		page = page || has("\\A\\s*(?:HTTP/|<)", parts[i]);
		xml = xml || (parts[i].n >= 5 && !memcmp(parts[i].p, "<?xml", 5));
	}
	web = web || (page && !xml);
	for (size_t i = 0; i < n; i++) {
		struct bytes part = parts[i];
		struct match match;

		if (i)
			put(&out, "\n", 1);
		if (web) { /* without a status line there is no head */
			if (part.n < 5 || memcmp(part.p, "HTTP/", 5))
				continue;
			if (find("\\r?\\n\\r?\\n", part, 0, &match))
				part.n = match.from[0];
		}
		put(&out, part.p, part.n);
	}
	return done(&out);
}

/* The answer without what no rule reads. A server can send anything, and a long answer costs time.
 */
static void shorten(struct pool *pool, struct seen *seen)
{
	const struct answer *answer = seen->answer;
	size_t limit = answer->n ? 65536 / answer->n : 0;

	seen->parts = take(pool, answer->n * sizeof(*seen->parts));
	seen->n_parts = answer->n;
	if (answer->n && same_words(answer->question, "http /metrics") &&
	    answer->parts[0].n > 3000) {
		/* Of a long list only the lines about the system and the program. A border between
		 * two parts can stand in a line. */
		struct bytes data = answer->parts[0];
		struct text out = { .pool = pool }, lines = { .pool = pool };
		struct match match;
		size_t head = find("\\r\\n\\r\\n", data, 0, &match) ? match.from[0] + 40 : 39,
		       at = 0;
		struct bytes joined;

		head = head < 2000 ? 2000 : head;
		head = head > 3 * (limit / 4) ? 3 * (limit / 4) : head;
		put(&out, data.p, head < data.n ? head : data.n);
		for (int i = 0;
		     i < 4 &&
		     find("\\n(?:node_uname_info|node_exporter_build_info)\\{[^}]{1,2000}\\}[^\\n]{0,99}",
			  data, at, &match);
		     i++) {
			put(&lines, data.p + match.from[0], match.to[0] - match.from[0]);
			at = match.to[0];
		}
		joined = done(&lines);
		for (at = 0; find("\\r\\n[0-9a-fA-F]{1,8}\\r\\n", joined, at, &match);
		     at = match.to[0])
			put(&out, joined.p + at, match.from[0] - at);
		put(&out, joined.p + at, joined.n - at);
		put(&out, "\n", 1);
		seen->parts[0] = done(&out);
		seen->n_parts = 1;
		return;
	}
	for (size_t i = 0; i < answer->n; i++) {
		size_t most = 3 * (limit / 3);

		seen->parts[i] = copy(pool, answer->parts[i].p,
				      answer->parts[i].n < most ? answer->parts[i].n : most);
	}
}

static void add_shown(struct pool *pool, struct seen *seen, const char *source, const char *version)
{
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, source))
			return;
	seen->shown = more(pool, seen->shown, seen->n_shown * sizeof(*seen->shown),
			   (seen->n_shown + 1) * sizeof(*seen->shown));
	seen->shown[seen->n_shown++] = (struct shown){ source, version };
}

/* Puts the numbers of the version into the name: mysql-{0}.{1} */
static const char *fill_in_numbers(struct pool *pool, const char *source, const char *version)
{
	struct text out = { .pool = pool };
	char number[2][24] = { "", "" };
	int n = 0;

	for (const char *p = version; *p && n < 2; n++) {
		size_t k = 0;

		while (*p && !isdigit((unsigned char)*p))
			p++;
		while (isdigit((unsigned char)*p)) {
			if (k < sizeof(number[0]) - 1)
				number[n][k++] = *p;
			p++;
		}
		number[n][k] = 0;
	}
	for (; *source; source++) {
		if (source[0] == '{' && (source[1] == '0' || source[1] == '1') &&
		    source[2] == '}') {
			put_words(&out, number[source[1] - '0']);
			source += 2;
		} else {
			put(&out, source, 1);
		}
	}
	return done(&out).p;
}

static void read_rule(struct pool *pool, struct seen *seen, const struct rule *rule)
{
	const struct answer *answer = seen->answer;
	const char *page = page_of(rule->source), *version;
	struct bytes in = rule->ports[0] || (page && has(page, seen->text)) ? seen->text :
									      seen->head;
	struct match match;

	if (rule->ports[0] ? !on_port(rule->ports, 6, plain_port(answer->port)) : answer->udp)
		return;
	/* no real version is longer */
	if (!find(rule->pattern, in, 0, &match) || match.to[1] - match.from[1] >= 200)
		return;
	version = group(pool, in, &match, 1);
	add_shown(pool, seen, fill_in_numbers(pool, rule->source, version), version);
}

/* Its version is three bytes. 255 stands for a number that does not fit into one. */
static void read_mumble(struct pool *pool, struct seen *seen)
{
	struct text out = { .pool = pool };
	struct match match;

	if (!find(MUMBLE, seen->text, 0, &match))
		return;
	for (int i = 1; i <= 3; i++) {
		unsigned char c = (unsigned char)seen->text.p[match.from[i]];

		if (c != 255)
			put_words(&out, words(pool, i > 1 ? ".%d" : "%d", c));
	}
	add_shown(pool, seen, "mumble", done(&out).p);
}

/* It writes each letter with two bytes. */
static void read_samba(struct pool *pool, struct seen *seen)
{
	struct text out = { .pool = pool };
	struct match match;

	if (!find("S\\0a\\0m\\0b\\0a\\0 \\0((?:[\\w.+~:-]\\0)+)", seen->text, 0, &match))
		return;
	for (size_t i = match.from[1]; i < match.to[1]; i += 2)
		put(&out, seen->text.p + i, 1);
	/* "4.22.8-Debian-4.22.8+dfsg-0+deb13u1": Debian 13 puts its package behind the version */
	add_shown(pool, seen, "samba",
		  replace_all(pool, "^[\\d.]+-(?:Debian|Ubuntu)-(?=\\d)|-(?:Debian|Ubuntu)$",
			      done(&out).p, ""));
}

/* The programs and their versions as one answer shows them */
static void read_shown(struct pool *pool, struct seen *seen)
{
	for (size_t i = 0; i < n_rules; i++)
		read_rule(pool, seen, &rules[i]);
	if (seen->answer->port == 64738)
		read_mumble(pool, seen);
	if (seen->answer->port == 445)
		read_samba(pool, seen);
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, "mariadb")) { /* it also looks like MySQL */
			seen->shown[0] = seen->shown[i];
			seen->n_shown = 1;
		}
}

/* A web server can send a page in pieces with the size between them, and a version can stand on
 * both sides. */
static struct bytes without_marks(struct pool *pool, struct bytes from)
{
	struct text out = { .pool = pool };
	struct match match;
	size_t at = 0;

	if (!has("(?i)\\nTransfer-Encoding: *chunked", from))
		return from;
	while (find("(?<=[\\w.+~-])\\r\\n[0-9a-fA-F]{1,8}\\r\\n(?=[\\w.+~-])", from, at, &match)) {
		put(&out, from.p + at, match.from[0] - at);
		at = match.to[0];
	}
	put(&out, from.p + at, from.n - at);
	return done(&out);
}

struct seen *read_answers(struct pool *pool, struct answer *answers, size_t n, size_t *n_seen)
{
	struct seen *out = take(pool, n * sizeof(*out));

	*n_seen = 0;
	for (size_t i = 0; i < n; i++) {
		struct seen *seen = &out[*n_seen];
		struct text text = { .pool = pool }, head = { .pool = pool };
		bool any = false;

		if (answers[i].error)
			continue;
		*seen = (struct seen){ .answer = &answers[i] };
		shorten(pool, seen);
		for (size_t k = 0; k < seen->n_parts; k++) {
			any = any || seen->parts[k].n;
			put(&text, "\n", 1);
			put(&text, seen->parts[k].p, seen->parts[k].n);
		}
		/* a closed door is an answer too */
		if (!any && !(seen->n_parts && answers[i].has_closed))
			continue;
		if (!seen->n_parts)
			put(&text, "\n", 1);
		seen->text = without_marks(pool, done(&text));
		seen->spoken = spoken_text(pool, &answers[i], seen->parts, seen->n_parts);
		put(&head, "\n", 1);
		put(&head, seen->spoken.p, seen->spoken.n);
		seen->head = done(&head);
		read_shown(pool, seen);
		(*n_seen)++;
	}
	return out;
}

bool is_shown(const struct seen *seen, const char *source, const char *version)
{
	for (size_t i = 0; i < seen->n_shown; i++)
		if (same_words(seen->shown[i].source, source) &&
		    same_words(seen->shown[i].version, version))
			return true;
	return false;
}

/* Whether the answer shows that it can be passed on from another computer */
bool is_passed_on(struct pool *pool, const struct seen *seen, const char *source)
{
	if (starts_with(seen->head.p, "\nSIP/"))
		return false; /* an answer about telephony repeats the "Via" of the question */
	return has(CACHE, seen->head) || (same_words(family_of(pool, source), "php") &&
					  has("(?i)\\nServer: (?!Apache)", seen->head));
}
