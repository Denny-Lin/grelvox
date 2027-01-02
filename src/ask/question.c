/* Puts questions together */
#include "ask.h"

void question(struct maker *m, const char *name)
{
	size_t n = m->out.n;

	m->out.in = more(m->pool, m->out.in, n * sizeof(*m->out.in), (n + 1) * sizeof(*m->out.in));
	m->out.in[n].name = name;
	m->out.n++;
}

void step(struct maker *m, enum step_kind kind, struct bytes data)
{
	struct question *last = &m->out.in[m->out.n - 1];

	last->steps = more(m->pool, last->steps, last->n * sizeof(*last->steps),
			   (last->n + 1) * sizeof(*last->steps));
	last->steps[last->n++] = (struct step){ .kind = kind, .data = data };
}

void wait_first(struct maker *m)
{
	step(m, WAIT, NO_BYTES);
}

void build(struct maker *m,
	   struct bytes (*make)(struct pool *, const char *, const struct bytes *, size_t))
{
	step(m, BUILD, NO_BYTES);
	m->out.in[m->out.n - 1].steps[m->out.in[m->out.n - 1].n - 1].build = make;
}

void zeros(struct text *t, size_t n)
{
	while (n--)
		put(t, "", 1);
}

/* One value as in X.509, LDAP and Kerberos: kind, length, content */
struct bytes der(struct pool *pool, int tag, struct bytes body)
{
	struct text t = { .pool = pool };

	put_number(&t, (uint64_t)tag, 1, true);
	if (body.n >= 256)
		put_number(&t, 0x820000 | body.n, 3, true);
	else if (body.n >= 128)
		put_number(&t, 0x8100 | body.n, 2, true);
	else
		put_number(&t, body.n, 1, true);
	put(&t, body.p, body.n);
	return done(&t);
}

struct bytes join(struct pool *pool, size_t n, const struct bytes *parts)
{
	struct text t = { .pool = pool };

	for (size_t i = 0; i < n; i++)
		put(&t, parts[i].p, parts[i].n);
	return done(&t);
}

struct bytes with_size(struct pool *pool, int size, struct bytes body)
{
	struct text t = { .pool = pool };

	put_number(&t, body.n, size, true);
	put(&t, body.p, body.n);
	return done(&t);
}
