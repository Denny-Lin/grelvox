/* What is said about one program: which repairs it misses, and how certain that is */
#include "judge.h"

#include <string.h>

/* Ubuntu Pro has some fixes earlier, in packages with ~esm in their version. */
bool is_missing(const struct fix *fix, const char *version)
{
	return older(version, fix->version) &&
	       !(strstr(version, "~esm") && fix->pro && !older(version, fix->pro));
}

/* Each fix that all of these packages miss gets "all", each that some of them miss gets MAYBE. */
void weigh_fixes(struct verdict *verdict, const struct list *same, int all)
{
	for (size_t i = 0; i < verdict->about->n_fixes; i++) {
		size_t missing = 0;

		for (size_t k = 0; k < same->n; k++)
			missing += is_missing(&verdict->about->fixes[i], same->in[k]);
		verdict->level[i] = (unsigned char)(same->n && missing == same->n ? all :
						    missing			  ? MAYBE :
										    0);
	}
}

void lower_certainty(struct verdict *verdict, int from, int to)
{
	for (size_t i = 0; verdict->about && i < verdict->about->n_fixes; i++)
		if (verdict->level[i] >= from)
			verdict->level[i] = (unsigned char)to;
}

/* The program may come from elsewhere (a container, another repository), also where it names the
 * system. */
void never_certain(struct verdict *verdict)
{
	lower_certainty(verdict, CERTAIN, LIKELY);
}

static void set_about(struct pool *pool, struct verdict *verdict, struct source *about)
{
	verdict->about = about;
	verdict->level = take(pool, about->n_fixes + 1);
	verdict->guess = take(pool, about->n_fixes + 1);
}

/* The source that a version belongs to. Some have the number in their name: mariadb-10.6 */
static struct source *source_with(struct pool *pool, const struct data *data, int system,
				  const char *source, const char *version)
{
	struct source *about = source_of(data, system, source);
	const char *dot, *end;

	if (about || system < 0)
		return about;
	dot = strchr(version, '.');
	end = dot ? strchr(dot + 1, '.') : NULL;
	return source_of(data, system,
			 words(pool, "%s-%.*s", source,
			       (int)(end ? (size_t)(end - version) : strlen(version)), version));
}

/* The packages with this name, apart from the number in front */
static struct list same_packages(struct pool *pool, const struct version *versions, size_t n,
				 const char *version)
{
	const char *mine = plain(pool, version);
	struct list out = { 0 };

	for (size_t i = 0; i < n; i++)
		if (same_words(versions[i].plain, mine))
			add_word(pool, &out, versions[i].name);
	return out;
}

/* Adds the packages of one of these versions of the project */
static void add_possible(struct pool *pool, struct list *to, const struct version *versions,
			 size_t n, const struct list *shown)
{
	for (size_t i = 0; i < n; i++)
		if (is_start(versions[i].upstream, shown->in[0]) ||
		    in_list(shown, versions[i].upstream))
			add_word(pool, to, versions[i].name);
}

/* "others": more versions of the project that are possible */
struct verdict judge_version(struct pool *pool, const struct data *data, int system,
			     const char *source, const char *version, const char *const *others,
			     size_t n_others)
{
	struct verdict out = {
		.source = source, .version = version, .system = system, .kind = UPSTREAM
	};
	struct source *about = source_with(pool, data, system, source, version);
	struct list same, shown = { 0 };
	bool is_whole = strchr(version, '-') != NULL;

	if (!about) {
		/* No fix is known for any version of it, so nothing tells whether the package is
		 * of the distribution. */
		out.kind = is_whole ? UNLISTED : UPSTREAM;
		out.unknown = true;
		return out;
	}
	set_about(pool, &out, about);
	add_word(pool, &shown, version);
	for (size_t i = 0; i < n_others; i++)
		add_word(pool, &shown, others[i]);
	same = same_packages(pool, about->versions, about->n_versions, version);
	if (!same.n)
		same = same_packages(pool, about->past, about->n_past, version);
	if (same.n) {
		out.kind = EXACT;
	} else if (is_whole) {
		out.kind = FOREIGN;
	} else {
		add_possible(pool, &same, about->versions, about->n_versions, &shown);
		add_possible(pool, &same, about->past, about->n_past, &shown);
	}
	if (!same.n) {
		out.unknown = true;
		return out;
	}
	out.has_group = true;
	out.group = shown;
	for (size_t i = 0; i < same.n; i++)
		add_word(pool, &out.group, same.in[i]);
	weigh_fixes(&out, &same, CERTAIN);
	return out;
}

/* The known packages of the release within the limits are possible. Lists of security updates do
 * not name all others. */
bool judge_release(struct pool *pool, struct source *about, const char *least, const char *below,
		   struct verdict *out)
{
	struct list all = { 0 }, same = { 0 };

	for (size_t i = 0; i < about->n_versions; i++)
		add_word(pool, &all, about->versions[i].name);
	for (size_t i = 0; i < about->n_past; i++)
		add_word(pool, &all, about->past[i].name);
	/* Ordinary updates are not in the lists of security updates, so each version that brings a
	 * fix counts too, unless it is older than the release. */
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
	*out = (struct verdict){ .source = about->name,
				 .version = "",
				 .system = about->system,
				 .kind = RELEASE,
				 .group = same,
				 .has_group = true,
				 .least = least,
				 .below = below,
				 .has_limits = true };
	set_about(pool, out, about);
	weigh_fixes(out, &same, LIKELY);
	return true;
}

struct verdict *verdict_of(struct state *s, int port, const char *source)
{
	for (size_t i = 0; i < s->report.n; i++)
		if (s->report.verdicts[i].port == port &&
		    same_words(s->report.verdicts[i].source, source))
			return &s->report.verdicts[i];
	return NULL;
}

/* Takes the place of what was said before about the same program at the same port */
void set_verdict(struct state *s, int port, bool udp, const char *source, struct verdict verdict)
{
	struct verdict *old = verdict_of(s, port, source);

	verdict.port = port;
	verdict.source = source;
	verdict.udp = udp && !(old && !old->udp);
	if (!old) {
		if (s->report.n == s->room) {
			size_t room = s->room ? s->room * 2 : 16;

			s->report.verdicts = more(s->pool, s->report.verdicts,
						  s->report.n * sizeof(verdict),
						  room * sizeof(verdict));
			s->room = room;
		}
		old = &s->report.verdicts[s->report.n++];
	}
	*old = verdict;
}

bool has_family(struct state *s, int port, const char *name)
{
	for (size_t i = 0; i < s->report.n; i++)
		if (s->report.verdicts[i].port == port &&
		    same_words(family_of(s->pool, s->report.verdicts[i].source), name))
			return true;
	return false;
}
