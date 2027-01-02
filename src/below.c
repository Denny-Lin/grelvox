/* What the services stand on: the libraries for TLS and the kernel */
#include "judge.h"

#include <stdlib.h>
#include <string.h>

struct kernel {
	const char *version, *flavour; /* no version: one that is not read here */
};

struct kernels {
	struct kernel in[16];
	size_t n;
};

/* The library that a service uses for TLS, at port 0. Only services that name this release, or whose exact package is
 * known, count, for a container has its own library; one of the same release looks the same. A service that was not
 * started again still has the old one, so the newest answer counts: this is what runs, not what is installed. */
void find_libraries(struct state *s)
{
	struct list kept = {0};
	struct said whole;
	struct source *about = source_of(s->data, s->v.system, "openssl");
	int system = s->v.system;

	if (!about || !judge_release(s->pool, about, NULL, NULL, &whole))
		return;
	for (size_t l = 0; l < n_libraries; l++) {
		const struct library *library = &libraries[l];
		const struct border *border = &systems[system].borders[library->border];
		const struct list *known = kept.n ? &kept : &whole.group;
		struct list same = {0};
		bool old = false, new = false;

		for (size_t i = 0; border->last && i < s->n_seen; i++) {
			const struct seen *seen = &s->seen[i];
			bool exact = false, mine = false, named = false, doubt = false, cached = false;

			if (!same_words(seen->answer->question, library->question) || !seen->n_parts)
				continue;
			for (size_t k = 0; k < s->v.n; k++) {
				const struct said *said = &s->v.said[k];

				if (said->port != seen->answer->port || !has(library->users, bytes(said->source)))
					continue;
				mine = true;
				exact = exact || (said->kind == EXACT && !said->shared);
				/* older releases have the same name */
				doubt = doubt || said->unknown || (same_words(said->source, "postfix") && !systems[system].own_postfix && said->has_limits && !said->least && !said->below);
			}
			for (size_t k = 0; k < s->n_seen; k++)
				if (s->seen[k].answer->port == seen->answer->port) {
					named = named || has(systems[system].greeting, s->seen[k].spoken);
					cached = cached || has(CACHE, s->seen[k].head); /* the library is that of the program in front */
				}
			if (!mine || cached || !(exact || (named && !doubt)) || !has(library->ready, seen->n_parts > 1 ? seen->parts[seen->n_parts - 2] : BYTES("")))
				continue;
			if (has(library->old, seen->parts[seen->n_parts - 1]))
				old = true;
			else if (has(library->new, seen->parts[seen->n_parts - 1]))
				new = true;
		}
		if (!old && !new)
			continue;
		for (size_t k = 0; k < known->n; k++)
			if (new ? older(border->last, known->in[k]) : older(known->in[k], border->first))
				add_word(s->pool, &same, known->in[k]);
		if (!same.n) /* services with two libraries: the newer one */
			for (size_t k = 0; k < whole.group.n; k++)
				if (older(border->last, whole.group.in[k]))
					add_word(s->pool, &same, whole.group.in[k]);
		kept = same.n ? same : *known;
	}
	if (!kept.n)
		return;
	whole.how = "mark";
	whole.group = kept;
	weigh_fixes(&whole, &kept, LIKELY);
	set_said(s, 0, false, "openssl", whole);
}

static void add_kernel(struct kernels *to, struct kernel kernel)
{
	for (size_t i = 0; i < to->n; i++)
		if (same_words(to->in[i].version, kernel.version) && same_words(to->in[i].flavour, kernel.flavour))
			return;
	if (to->n < sizeof(to->in) / sizeof(*to->in))
		to->in[to->n++] = kernel;
}

static int by_kernel(const void *a, const void *b)
{
	const struct kernel *x = a, *y = b;
	int out = strcmp(x->version, y->version);

	return out ? out : strcmp(x->flavour, y->flavour);
}

/* The kernel that runs. In a container it is the one of the computer below. A page can quote the kernel of any computer,
 * so only the places where the two programs put it count. */
void find_kernels(struct state *s)
{
	struct kernels own = {.n = 0}, passed_on = {.n = 0}, *from;
	int system = s->v.system;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];
		bool metrics = same_words(seen->answer->question, "http /metrics"), passed;
		const char *place = metrics ? "\\nnode_uname_info\\{[^\\n]*?release=\"([^\"\\n]*)\",sysname=\"Linux\",version=\"([^\"\\n]*)\"" : "Linux \\S+ (\\d[^\\n]*)";
		struct match match, parts;

		if (metrics ? !has(page_of("prometheus-node-exporter"), seen->text) : !same_words(seen->answer->question, "sysdescr"))
			continue;
		/* Some servers in front only write the names in the head in small letters. */
		passed = metrics && (has(PASSED, seen->head) || !has("\\nContent-Type:", seen->spoken));
		for (size_t at = 0; find(place, seen->text, at, &match); at = match.to[0]) {
			struct bytes said = bytes(metrics ? words(s->pool, "%s %s", group(s->pool, seen->text, &match, 1), group(s->pool, seen->text, &match, 2)) : group(s->pool, seen->text, &match, 1));
			struct kernel kernel = {"", said.p};

			if (find("Debian (\\d[\\w.+~]*-[\\w.+~]+) \\(\\d{4}-", said, 0, &parts))
				kernel = (struct kernel){group(s->pool, said, &parts, 1), "generic"};
			else if (find("^(\\d+\\.\\d+\\.\\d+-\\d+)-([a-z][\\w-]*)\\W.{0,40}?#(\\d[\\d.]*(?:~[\\d.]+)?)-Ubuntu", said, 0, &parts))
				kernel = (struct kernel){words(s->pool, "%s.%s", group(s->pool, said, &parts, 1), group(s->pool, said, &parts, 3)), group(s->pool, said, &parts, 2)};
			add_kernel(passed ? &passed_on : &own, kernel);
		}
	}
	from = own.n ? &own : &passed_on;
	qsort(from->in, from->n, sizeof(*from->in), by_kernel); /* of several, always the same one is named */
	for (size_t i = 0; i < from->n; i++)
		for (size_t k = 0; k < s->data->n_sources[system]; k++) {
			struct source *about = &s->data->sources[system][k];
			const struct kernel *kernel = &from->in[i];
			bool fits = same_words(kernel->flavour, "generic") ? same_words(about->name, "linux") || starts_with(about->name, "linux-hwe")
				: same_words(replace_all(s->pool, "-[\\d.]+$", about->name, ""), words(s->pool, "linux-%s", kernel->flavour));
			struct said said, *old;

			if (!fits || !is_known(about, kernel->version))
				continue;
			said = judge_version(s->pool, s->data, system, about->name, kernel->version, NULL, 0);
			never_certain(&said); /* a kernel can be patched while it runs */
			if (own.n != 1) { /* of a computer behind this one, or one of several */
				lower_certainty(&said, LIKELY, MAYBE);
				said.through = true;
				old = said_of(s, 0, about->name);
				for (size_t f = 0; old && f < about->n_fixes; f++)
					if (old->level[f] == MAYBE)
						said.level[f] = MAYBE;
			}
			set_said(s, 0, false, about->name, said);
		}
}
