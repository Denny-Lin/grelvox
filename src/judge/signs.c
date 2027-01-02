/* Signs that leave fewer packages: answers that a repair has changed, and the time of the start */
#include "judge.h"

#include <stdlib.h>
#include <string.h>

/* The ports where Tomcat itself answers. It takes the oldest form of a question, without a version,
 * and most servers that could stand before it do not. An nginx that was told to hide its name does,
 * and nothing shows that. */
int *direct_ports(struct state *s, size_t *n)
{
	int *out = take(s->pool, (s->n_seen + 1) * sizeof(*out));
	size_t kept = 0;

	*n = 0;
	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		if (same_words(seen->answer->question, "short") && seen->n_parts &&
		    has("\\A(?i)<!doctype html.*?HTTP Status 4", seen->parts[0]) &&
		    !on_port(out, *n, seen->answer->port))
			out[(*n)++] = seen->answer->port;
	}
	for (size_t i = 0; i < *n; i++) {
		bool passed = false;

		for (size_t k = 0; k < s->n_seen; k++)
			passed = passed || (s->seen[k].answer->port == out[i] &&
					    has(PASSED, s->seen[k].head));
		if (!passed)
			out[kept++] = out[i];
	}
	*n = kept;
	return out;
}

/* Ports of an Apache with PHP that no page shows. The packages of PHP forbid names that end in
 * .phps, whether the file is there or not. They also give it the names that end in .phar: inside
 * Apache it says that such a file is not there, where Apache itself answers OPTIONS for any name,
 * and for PHP-FPM the list of what is allowed is empty. */
bool is_behind(struct state *s, int port)
{
	int forbidden = 0, missing = 0;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		struct match match;
		struct bytes part[2];
		bool apache = true;

		if (seen->answer->port != port)
			continue;
		if (has("\\nServer: Apache", seen->spoken) &&
		    find("\\A\\nHTTP/1\\.\\d (\\d+)", seen->text, 0, &match)) {
			int status = atoi(seen->text.p + match.from[1]);

			if (same_words(seen->answer->question, "http /lab.phps"))
				forbidden = status == 403;
			if (same_words(seen->answer->question, "http /lab-not-there"))
				missing = status == 404;
		}
		if (!same_words(seen->answer->question, "allowed") || seen->n_parts != 2)
			continue;
		for (int k = 0; k < 2; k++) {
			struct text head = { .pool = s->pool };
			size_t n = find("\\r?\\n\\r?\\n", seen->parts[k], 0, &match) ?
					   match.from[0] :
					   seen->parts[k].n;

			put(&head, seen->parts[k].p, n);
			put(&head, "\r", 1);
			part[k] = done(&head);
			apache = apache && has("\\nServer: Apache", part[k]);
		}
		if (apache && has("\\AHTTP/1\\.1 200 .*?\\nAllow: [A-Z]", part[0]) &&
		    has("\\AHTTP/1\\.1 (?:404 |200 .*?\\nAllow: *\\r)", part[1]))
			return true;
	}
	return forbidden && missing;
}

/* A program that shows only what it is */
void judge_hints(struct state *s, const struct seen *seen)
{
	const struct answer *answer = seen->answer;
	struct list found = { 0 };
	int system = s->report.system;

	for (size_t i = 0; i < n_hints; i++) {
		const struct hint *hint = &hints[i];
		struct bytes in = seen->text;

		if (in_list(&found, hint->source) ||
		    (hint->ports[0] ? !on_port(hint->ports, 6, plain_port(answer->port)) :
				      answer->udp))
			continue;
		if (!hint->ports[0] && strstr(hint->pattern, "Server")) {
			struct text head = { .pool = s->pool };

			put(&head, seen->spoken.p, seen->spoken.n);
			put(&head, "\r", 1);
			in = done(&head);
		}
		if (!has(hint->pattern, in))
			continue;
		add_word(s->pool, &found, hint->source);
		for (size_t k = 0; k < s->data->n_sources[system]; k++) {
			struct source *about = &s->data->sources[system][k];
			struct verdict verdict;

			if (!same_words(about->name, hint->source) &&
			    !(same_words(hint->source, "postgresql") &&
			      same_words(family_of(s->pool, about->name), "postgresql")))
				continue;
			if (starts_with(about->name, "tomcat") &&
			    !on_port(s->tomcats, s->n_tomcats, answer->port))
				continue;
			if (!has_family(s, answer->port, family_of(s->pool, about->name)) &&
			    judge_release(s->pool, about, hint->least, hint->below, &verdict))
				set_verdict(s, answer->port, answer->udp, about->name, verdict);
		}
	}
}

/* Whether the list for the key exchange is whole: the one of the host keys follows it. */
static bool offers_whole_list(struct bytes text)
{
	struct match match;

	return find("diffie-hellman|mlkem", text, 0, &match) &&
	       find("rsa-sha2|ssh-ed25519|ecdsa-sha2", text, match.to[0], NULL);
}

/* A server without the fix of CVE-2023-48795 does not offer "kex-strict": this parts the packages
 * of one version of OpenSSH and of Dropbear, which sends its list without a question. */
static void apply_terrapin_to(struct state *s, const char *source)
{
	struct source *about = source_of(s->data, s->report.system, source);
	const char *fix = NULL;

	for (size_t i = 0; about && i < about->n_fixes; i++)
		if (same_words(about->fixes[i].cve, "CVE-2023-48795"))
			fix = about->fixes[i].version;
	for (size_t i = 0; fix && i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		struct verdict *verdict = verdict_of(s, seen->answer->port, source);
		struct list same = { 0 }, group = { 0 };
		bool strict;

		if (!verdict || verdict->kind != UPSTREAM || !verdict->has_group ||
		    !offers_whole_list(seen->text))
			continue;
		strict = has("kex-strict-s", seen->text);
		for (size_t k = 0; k < verdict->group.n; k++)
			if (is_known(about, verdict->group.in[k]) &&
			    older(verdict->group.in[k], fix) != strict)
				add_word(s->pool, &same, verdict->group.in[k]);
		if (!same.n)
			continue;
		add_word(s->pool, &group, verdict->version);
		for (size_t k = 0; k < same.n; k++)
			add_word(s->pool, &group, same.in[k]);
		verdict->how = "key exchange";
		verdict->group = group;
		weigh_fixes(verdict, &same, LIKELY);
	}
}

void apply_terrapin(struct state *s)
{
	apply_terrapin_to(s, "openssh");
	apply_terrapin_to(s, "dropbear");
}

/* The part of the answers that the rule looks at. An empty one only counts if the server kept the
 * connection open. */
static bool get_part(const struct mark *mark, const struct seen *seen, struct bytes *part)
{
	const struct answer *answer = seen->answer;
	bool is_open = answer->has_closed && !answer->closed;

	if (mark->number == ALL_ANSWERS)
		*part = seen->text;
	else if (mark->number == HUNG_UP)
		*part = is_open					 ? BYTES("open") :
			answer->has_closed && answer->closed > 0 ? BYTES("closed") :
								   BYTES("");
	else if ((size_t)mark->number < seen->n_parts)
		*part = seen->parts[mark->number];
	else
		return false;
	return part->n || is_open;
}

/* Whether a service at this port names the family of the system, for example "Ubuntu" */
static bool names_family(const struct state *s, int port, const char *pattern)
{
	const char *family = systems[s->report.system].family;
	struct match match;

	for (size_t i = 0; i < s->n_seen; i++) {
		struct bytes text = s->seen[i].text;

		if (s->seen[i].answer->port != port)
			continue;
		for (size_t at = 0; find(pattern, text, at, &match); at = match.to[0])
			if (same_words(group(s->pool, text, &match, 1), family))
				return true;
	}
	return false;
}

static bool is_sure(const struct state *s, const struct mark *mark, int port)
{
	if (!mark->sure)
		return false;
	if (mark->sure_port && mark->sure_port != port)
		return false;
	return !mark->names_family || names_family(s, port, mark->names_family);
}

/* The packages that answer like this: those from before the fix, or those with it */
static struct list on_one_side(struct state *s, const struct source *about, const struct list *from,
			       const struct border *border, bool before)
{
	struct list same = { 0 };

	for (size_t i = 0; i < from->n; i++) {
		const char *version = from->in[i];

		if (!is_package(about, version))
			continue;
		if (before ? older(version, border->first) : older(border->last, version))
			add_word(s->pool, &same, version);
	}
	return same;
}

static void apply_mark(struct state *s, const struct mark *mark, const struct seen *seen)
{
	const struct border *border = &systems[s->report.system].borders[mark->border];
	int port = seen->answer->port;
	struct verdict *verdict = verdict_of(s, main_port(port), mark->source);
	struct bytes part;
	struct list same;
	bool before, sure;

	if (!same_words(seen->answer->question, mark->question))
		return;
	if (!verdict || !verdict->about || !verdict->group.n)
		return;
	if (verdict->kind != RELEASE && verdict->kind != UPSTREAM)
		return;
	if (!get_part(mark, seen, &part) || (mark->whole && !has(mark->whole, seen->text)))
		return;
	if (mark->cached && has(mark->cached, seen->text))
		return;

	before = has(mark->old, part);
	if (before == has(mark->new, part))
		return; /* neither, or both */
	sure = is_sure(s, mark, port);
	same = on_one_side(s, verdict->about,
			   !sure && verdict->has_weak ? &verdict->weak : &verdict->group, border,
			   before);
	if (!same.n)
		return;
	if (!sure) {
		verdict->weak = same;
		verdict->has_weak = true;
		return;
	}
	verdict->how = "mark";
	verdict->group = same;
	weigh_fixes(verdict, &same, LIKELY);
}

/* Takes away the packages that answer in another way than this server did. */
void apply_marks(struct state *s)
{
	for (size_t i = 0; i < n_marks; i++) {
		if (!systems[s->report.system].borders[marks[i].border].last)
			continue; /* this rule tells nothing about this system */
		for (size_t k = 0; k < s->n_seen; k++)
			apply_mark(s, &marks[i], &s->seen[k]);
	}
}

/* When the program started, if it tells how long it runs. What came out later cannot be in it. 0:
 * not known. Only programs that count with a clock that nobody can set. Redis and beanstalkd
 * subtract two times of the day. */
static int64_t start_time(const struct seen *seen, const char *source, const struct source *about)
{
	struct match match;
	struct bytes text = seen->text;
	int64_t begun, first;

	if (!seen->answer->time || !about->n_made)
		return 0;
	if (same_words(source, "mosquitto") && !starts_with(text.p, "\nHTTP/") &&
	    find("\\0\\x12\\$SYS/broker/uptime(\\d{1,12}) seconds", text, 0, &match))
		begun = atoll(text.p + match.from[1]);
	else if (same_words(source, "haproxy") && has(page_of("haproxy"), text) &&
		 find("<b>uptime = </b> (\\d{1,9})d (\\d{1,9})h(\\d{1,9})m(\\d{1,9})s", text, 0,
		      &match))
		begun = atoll(text.p + match.from[1]) * DAY + atoll(text.p + match.from[2]) * 3600 +
			atoll(text.p + match.from[3]) * 60 + atoll(text.p + match.from[4]);
	else
		return 0;
	begun = seen->answer->time - begun;
	first = about->made[0].time;
	for (size_t i = 0; i < about->n_made; i++)
		first = about->made[i].time < first ? about->made[i].time : first;
	return begun >= first ? begun : 0; /* older than the release: a wrong clock */
}

void find_started(struct state *s)
{
	for (size_t i = 0; i < s->n_seen; i++)
		for (size_t k = 0; k < s->report.n; k++) {
			struct verdict *verdict = &s->report.verdicts[k];
			const struct source *about = verdict->about;
			int64_t begun;

			if (verdict->port != s->seen[i].answer->port || verdict->kind != UPSTREAM ||
			    !verdict->has_group || !about ||
			    !same_words(about->name, verdict->source))
				continue;
			begun = start_time(&s->seen[i], verdict->source, about);
			for (size_t f = 0; begun && f < about->n_fixes; f++) {
				const int64_t *made =
					day_of(about->made, about->n_made, about->fixes[f].version);

				/* some get it before its day */
				if (verdict->level[f] == MAYBE && made && *made > begun)
					verdict->level[f] = LIKELY;
			}
		}
}
