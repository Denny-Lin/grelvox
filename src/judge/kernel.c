/* The kernel that runs. In a container it is the one of the computer below. A page can quote the
 * kernel of any computer, so only the places where the two programs put it count. */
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

static void add_kernel(struct kernels *to, struct kernel kernel)
{
	for (size_t i = 0; i < to->n; i++)
		if (same_words(to->in[i].version, kernel.version) &&
		    same_words(to->in[i].flavour, kernel.flavour))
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

/* Reads what "uname" says: the number of the package and its flavour, such as "generic" or "aws" */
static struct kernel read_kernel(struct pool *pool, struct bytes text)
{
	struct match match;

	if (find("Debian (\\d[\\w.+~]*-[\\w.+~]+) \\(\\d{4}-", text, 0, &match))
		return (struct kernel){ group(pool, text, &match, 1), "generic" };
	if (find("^(\\d+\\.\\d+\\.\\d+-\\d+)-([a-z][\\w-]*)\\W.{0,40}?#(\\d[\\d.]*(?:~[\\d.]+)?)-Ubuntu",
		 text, 0, &match))
		return (struct kernel){ words(pool, "%s.%s", group(pool, text, &match, 1),
					      group(pool, text, &match, 3)),
					group(pool, text, &match, 2) };
	return (struct kernel){ "", text.p };
}

/* Prometheus names the release and the version of the kernel in two places. */
static void read_metrics(struct pool *pool, const struct seen *seen, struct kernels *to)
{
	struct match match;

	for (size_t at = 0;
	     find("\\nnode_uname_info\\{[^\\n]*?release=\"([^\"\\n]*)\",sysname=\"Linux\",version=\"([^\"\\n]*)\"",
		  seen->text, at, &match);
	     at = match.to[0])
		add_kernel(to, read_kernel(pool, bytes(words(pool, "%s %s",
							     group(pool, seen->text, &match, 1),
							     group(pool, seen->text, &match, 2)))));
}

static void read_sysdescr(struct pool *pool, const struct seen *seen, struct kernels *to)
{
	struct match match;

	for (size_t at = 0; find("Linux \\S+ (\\d[^\\n]*)", seen->text, at, &match);
	     at = match.to[0])
		add_kernel(to, read_kernel(pool, bytes(group(pool, seen->text, &match, 1))));
}

/* Whether the package "linux", "linux-hwe-6.8" or "linux-aws" has this flavour */
static bool has_flavour(struct pool *pool, const char *source, const char *flavour)
{
	if (same_words(flavour, "generic"))
		return same_words(source, "linux") || starts_with(source, "linux-hwe");
	return same_words(replace_all(pool, "-[\\d.]+$", source, ""),
			  words(pool, "linux-%s", flavour));
}

/* "alone": it is the only one, and that of this computer */
static void say_kernel(struct state *s, struct source *about, const char *version, bool alone)
{
	struct verdict verdict = judge_version(s->pool, s->data, s->report.system, about->name,
					       version, NULL, 0),
		       *old;

	never_certain(&verdict); /* a kernel can be patched while it runs */
	if (!alone) {
		lower_certainty(&verdict, LIKELY, MAYBE);
		verdict.through = true;
		old = verdict_of(s, 0, about->name);
		for (size_t f = 0; old && f < about->n_fixes; f++)
			if (old->level[f] == MAYBE)
				verdict.level[f] = MAYBE;
	}
	set_verdict(s, 0, false, about->name, verdict);
}

void find_kernels(struct state *s)
{
	/* passed_on: of a computer behind this one */
	struct kernels own = { .n = 0 }, passed_on = { .n = 0 }, *from;

	for (size_t i = 0; i < s->n_seen; i++) {
		const struct seen *seen = &s->seen[i];

		if (same_words(seen->answer->question, "sysdescr"))
			read_sysdescr(s->pool, seen, &own);
		if (!same_words(seen->answer->question, "http /metrics") ||
		    !has(page_of("prometheus-node-exporter"), seen->text))
			continue;
		/* Some servers in front only write the names in the head in small letters. */
		if (has(PASSED, seen->head) || !has("\\nContent-Type:", seen->spoken))
			read_metrics(s->pool, seen, &passed_on);
		else
			read_metrics(s->pool, seen, &own);
	}
	from = own.n ? &own : &passed_on;
	/* of several, always the same one is named */
	qsort(from->in, from->n, sizeof(*from->in), by_kernel);
	for (size_t i = 0; i < from->n; i++)
		for (size_t k = 0; k < s->data->n_sources[s->report.system]; k++) {
			struct source *about = &s->data->sources[s->report.system][k];

			if (has_flavour(s->pool, about->name, from->in[i].flavour) &&
			    is_known(about, from->in[i].version))
				say_kernel(s, about, from->in[i].version, own.n == 1);
		}
}
