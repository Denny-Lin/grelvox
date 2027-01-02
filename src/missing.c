/* What is said about one program: which repairs it misses, and how certain that is */
#include "judge.h"

#include <string.h>

/* Ubuntu Pro has some fixes earlier, in packages with ~esm in their version. */
bool is_missing(const struct fix *fix, const char *version)
{
	return older(version, fix->version) && !(strstr(version, "~esm") && fix->pro && !older(version, fix->pro));
}

/* Each fix that all of these packages miss gets "all", each that some of them miss gets MAYBE. */
void weigh_fixes(struct said *said, const struct list *same, int all)
{
	for (size_t i = 0; i < said->about->n_fixes; i++) {
		size_t missing = 0;

		for (size_t k = 0; k < same->n; k++)
			missing += is_missing(&said->about->fixes[i], same->in[k]);
		said->level[i] = (unsigned char)(same->n && missing == same->n ? all : missing ? MAYBE : 0);
	}
}

void lower_certainty(struct said *said, int from, int to)
{
	for (size_t i = 0; said->about && i < said->about->n_fixes; i++)
		if (said->level[i] >= from)
			said->level[i] = (unsigned char)to;
}

/* The program may come from elsewhere (a container, another repository), also where it names the system. */
void never_certain(struct said *said)
{
	lower_certainty(said, CERTAIN, LIKELY);
}

static void set_about(struct pool *pool, struct said *said, struct source *about)
{
	said->about = about;
	said->level = take(pool, about->n_fixes + 1);
	said->guess = take(pool, about->n_fixes + 1);
}

/* "others": more versions of the project that are possible */
struct said judge_version(struct pool *pool, const struct data *data, int system, const char *source, const char *version, const char *const *others, size_t n_others)
{
	struct said out = {.source = source, .version = version, .system = system, .kind = UPSTREAM};
	struct source *about = source_of(data, system, source);
	const char *mine = plain(pool, version);
	struct list same = {0};
	bool is_package = strchr(version, '-') != NULL;

	if (!about && system >= 0) {
		const char *dot = strchr(version, '.'), *end = dot ? strchr(dot + 1, '.') : NULL;

		about = source_of(data, system, words(pool, "%s-%.*s", source, (int)(end ? (size_t)(end - version) : strlen(version)), version));
	}
	if (!about) { /* No fix is known for any version of it, so nothing tells whether the package is of the distribution. */
		out.kind = is_package ? UNLISTED : UPSTREAM;
		out.unknown = true;
		return out;
	}
	set_about(pool, &out, about);
	for (size_t i = 0; i < about->n_versions; i++)
		if (same_words(about->versions[i].plain, mine))
			add_word(pool, &same, about->versions[i].name);
	if (!same.n)
		for (size_t i = 0; i < about->n_past; i++)
			if (same_words(about->past[i].plain, mine))
				add_word(pool, &same, about->past[i].name);
	if (same.n) {
		out.kind = EXACT;
	} else if (is_package) {
		out.kind = FOREIGN;
	} else {
		for (int past = 0; past < 2; past++) {
			const struct version *from = past ? about->past : about->versions;

			for (size_t i = 0; i < (past ? about->n_past : about->n_versions); i++) {
				bool fits = is_start(from[i].upstream, version);

				for (size_t k = 0; k < n_others; k++)
					fits = fits || same_words(from[i].upstream, others[k]);
				if (fits)
					add_word(pool, &same, from[i].name);
			}
		}
	}
	if (!same.n) {
		out.unknown = true;
		return out;
	}
	out.has_group = true;
	add_word(pool, &out.group, version);
	for (size_t i = 0; i < n_others; i++)
		add_word(pool, &out.group, others[i]);
	for (size_t i = 0; i < same.n; i++)
		add_word(pool, &out.group, same.in[i]);
	weigh_fixes(&out, &same, CERTAIN);
	return out;
}

/* The known packages of the release within the limits are possible. Lists of security updates do not name all others. */
bool judge_release(struct pool *pool, struct source *about, const char *least, const char *below, struct said *out)
{
	struct list all = {0}, same = {0};

	for (size_t i = 0; i < about->n_versions; i++)
		add_word(pool, &all, about->versions[i].name);
	for (size_t i = 0; i < about->n_past; i++)
		add_word(pool, &all, about->past[i].name);
	/* Ordinary updates are not in the lists of security updates, so each version that brings a fix counts too, unless it is older than the release. */
	for (size_t i = 0; i < about->n_fixes; i++)
		for (size_t k = 0; k < about->n_versions; k++)
			if (older(about->versions[k].name, about->fixes[i].version)) {
				add_word(pool, &all, about->fixes[i].version);
				break;
			}
	for (size_t i = 0; i < all.n; i++) {
		const char *short_form = upstream(pool, all.in[i]);

		if ((!least || !older(short_form, least)) && (!below || older(short_form, below)))
			add_word(pool, &same, all.in[i]);
	}
	if (!same.n)
		return false;
	*out = (struct said){.source = about->name, .version = "", .system = about->system, .kind = RELEASE, .group = same, .has_group = true, .least = least, .below = below, .has_limits = true};
	set_about(pool, out, about);
	weigh_fixes(out, &same, LIKELY);
	return true;
}

struct said *said_of(struct state *s, int port, const char *source)
{
	for (size_t i = 0; i < s->v.n; i++)
		if (s->v.said[i].port == port && same_words(s->v.said[i].source, source))
			return &s->v.said[i];
	return NULL;
}

/* Takes the place of what was said before about the same program at the same port */
void set_said(struct state *s, int port, bool udp, const char *source, struct said said)
{
	struct said *old = said_of(s, port, source);

	said.port = port;
	said.source = source;
	said.udp = udp && !(old && !old->udp);
	if (!old) {
		if (s->v.n == s->room) {
			size_t room = s->room ? s->room * 2 : 16;

			s->v.said = more(s->pool, s->v.said, s->v.n * sizeof(said), room * sizeof(said));
			s->room = room;
		}
		old = &s->v.said[s->v.n++];
	}
	*old = said;
}

bool has_family(struct state *s, int port, const char *name)
{
	for (size_t i = 0; i < s->v.n; i++)
		if (s->v.said[i].port == port && same_words(family_of(s->pool, s->v.said[i].source), name))
			return true;
	return false;
}
