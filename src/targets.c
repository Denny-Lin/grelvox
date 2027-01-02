/* Which computers and ports to look at */
#include "work.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static bool inside(const struct network *network, const char *ip)
{
	unsigned char address[16];

	if (inet_pton(network->family, ip, address) != 1)
		return false;
	for (int i = 0; i < network->bits; i++)
		if ((address[i / 8] ^ network->address[i / 8]) >> (7 - i % 8) & 1)
			return false;
	return true;
}

static bool read_network(const char *from, struct network *out)
{
	char address[64];
	const char *slash = strchr(from, '/');
	size_t n = slash ? (size_t)(slash - from) : strlen(from);
	char *end = NULL;
	long bits;

	if (n >= sizeof(address))
		return false;
	memcpy(address, from, n);
	address[n] = 0;
	out->family = strchr(address, ':') ? AF_INET6 : AF_INET;
	if (inet_pton(out->family, address, out->address) != 1)
		return false;
	out->bits = out->family == AF_INET ? 32 : 128;
	if (slash) {
		bits = strtol(slash + 1, &end, 10);
		if (!isdigit((unsigned char)slash[1]) || *end || bits > out->bits)
			return false;
		out->bits = (int)bits;
	}
	/* ::ffff:192.0.2.1 is 192.0.2.1 */
	if (out->family == AF_INET6 && out->bits >= 96 &&
	    !memcmp(out->address, "\0\0\0\0\0\0\0\0\0\0\377\377", 12)) {
		out->family = AF_INET;
		out->bits -= 96;
		memmove(out->address, out->address + 12, 4);
	}
	return true;
}

static void add_target(struct targets *t, struct target one)
{
	if (t->n == t->room) {
		size_t room = t->room ? t->room * 2 : 64;

		t->in = more(&t->pool, t->in, t->n * sizeof(*t->in), room * sizeof(*t->in));
		t->room = room;
	}
	t->in[t->n++] = one;
}

static void add_range(struct targets *t, uint32_t first, uint32_t last)
{
	for (uint32_t i = first;; i++) {
		add_target(t, (struct target){ .ip = words(&t->pool, "%u.%u.%u.%u", i >> 24,
							   i >> 16 & 255, i >> 8 & 255, i & 255),
					       .single = first == last });
		if (i == last)
			break;
	}
}

/* 0.0.0.0/8 and ::, which some systems take for themselves */
static bool is_nobody(const struct network *one)
{
	return !memcmp(one->address, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
		       one->family == AF_INET ? 1 : 16);
}

/* "192.0.2.0/24" */
static void add_network(struct targets *t, const struct network *network, const char *from)
{
	const unsigned char *a = network->address;
	uint32_t first = (uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3];
	uint32_t size = network->bits ? (uint32_t)((uint64_t)1 << (32 - network->bits)) : 0;

	if (network->bits < 16)
		die("%s is too big. Look at it in parts of at most /16.", from);
	first &= ~(size - 1);
	if (network->bits < 31) /* the first and the last are no computers */
		add_range(t, first + 1, first + size - 2);
	else
		add_range(t, first, first + size - 1);
}

static void add_address(struct targets *t, const struct network *network, const char *from)
{
	char ip[INET6_ADDRSTRLEN];

	if (is_nobody(network))
		die("%s is no address of a computer", from);
	if (network->family == AF_INET && strchr(from, '/')) {
		add_network(t, network, from);
		return;
	}
	if (strchr(from, '/') && network->bits < 128)
		die("%s: networks are only possible with IPv4", from);
	inet_ntop(network->family, network->address, ip, sizeof(ip));
	add_target(t, (struct target){ .ip = words(&t->pool, "%s", ip), .single = true });
}

/* "192.0.2.10-20" */
static bool add_written_range(struct targets *t, const char *from)
{
	unsigned a, b, c, d, e;
	char end;

	if (sscanf(from, "%3u.%3u.%3u.%3u-%3u%c", &a, &b, &c, &d, &e, &end) != 5 || a > 255 ||
	    b > 255 || c > 255 || d > e || e > 255)
		return false;
	if (!a)
		die("%s is no address of a computer", from);
	add_range(t, a << 24 | b << 16 | c << 8 | d, a << 24 | b << 16 | c << 8 | e);
	return true;
}

/* One of the addresses of a name */
static void add_found(struct targets *t, const char *name, const struct addrinfo *one)
{
	struct network network;
	char ip[NI_MAXHOST];
	const char *problem = NULL;

	if (getnameinfo(one->ai_addr, one->ai_addrlen, ip, sizeof(ip), NULL, 0, NI_NUMERICHOST))
		return;
	if (strchr(ip, '%') || !read_network(ip, &network))
		problem = "an address with a zone is not possible";
	else if (is_nobody(&network))
		problem = "the name leads to no computer";
	else
		inet_ntop(network.family, network.address, ip, sizeof(ip));
	if (problem)
		fprintf(stderr, "grelvox: %s: %s: %s\n", name, ip, problem);
	add_target(t, (struct target){ .ip = words(&t->pool, "%s", ip),
				       .name = name,
				       .problem = problem,
				       .single = true });
}

static void add_name(struct targets *t, const char *name)
{
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *found;
	int error = getaddrinfo(name, NULL, &hints, &found);

	if (error) { /* the others can still be looked at */
		fprintf(stderr, "grelvox: %s: %s\n", name, gai_strerror(error));
		add_target(t, (struct target){ .ip = name,
					       .name = name,
					       .problem = words(&t->pool,
								"the name has no address: %s",
								gai_strerror(error)),
					       .single = true });
		return;
	}
	for (const struct addrinfo *one = found; one; one = one->ai_next)
		add_found(t, name, one);
	freeaddrinfo(found);
}

void read_target(struct targets *t, const char *from)
{
	struct network network;

	from = copy(&t->pool, from, strlen(from)).p;
	/* it can stand in a list of somebody else, and comes onto the screen */
	clean((char *)from);
	if (strchr(from, '%'))
		die("%s: an address with a zone is not possible", from);
	if (read_network(from, &network))
		add_address(t, &network, from);
	else if (add_written_range(t, from))
		return;
	else if (strspn(from, "0123456789./-") == strlen(from) || *from == '-')
		die("%s is no address, network or range", from);
	else
		add_name(t, from);
}

void add_not(struct targets *t, const char *from)
{
	struct network one;

	if (!read_network(from, &one))
		die("--exclude: %s is no address or network", from);
	t->not = more(&t->pool, t->not, t->n_not * sizeof(one), (t->n_not + 1) * sizeof(one));
	t->not [t->n_not++] = one;
}

/* Calls "what" for each word of a file; # begins a remark */
void read_words_of(struct targets *t, const char *path,
		   void (*what)(struct targets *, const char *))
{
	FILE *file = strcmp(path, "-") ? fopen(path, "r") : stdin;
	char line[1024];

	if (!file)
		die("%s: %s", path, strerror(errno));
	errno = 0;
	while (fgets(line, sizeof(line), file)) {
		if (!strchr(line, '\n') && !feof(file))
			die("%s: a line is too long", path);
		line[strcspn(line, "#")] = 0;
		for (char *at = line, *word; (word = strtok_r(at, " ,\t\r\n", &at));)
			what(t, word);
	}
	if (ferror(file))
		die("%s: %s", path, strerror(errno));
	if (file != stdin)
		fclose(file);
}

void read_list(struct targets *t, const char *list, void (*what)(struct targets *, const char *))
{
	char *at = copy(&t->pool, list, strlen(list)).p, *word;

	while ((word = strtok_r(at, ", ", &at)))
		what(t, word);
}

static bool is_excluded(const struct targets *t, const char *ip)
{
	for (size_t i = 0; i < t->n_not; i++)
		if (inside(&t->not [i], ip))
			return true;
	return false;
}

static void leave_out(struct targets *t, const char *name)
{
	size_t left = 0;

	for (size_t i = 0; i < t->n; i++)
		if (t->in[i].name != name)
			t->in[left++] = t->in[i];
	t->n = left;
}

/* A name that leads to an address that must not be touched is left out with all its addresses: they
 * are often the same computer. */
static void leave_out_names(struct targets *t)
{
	size_t i = 0;

	while (i < t->n) {
		const char *name = t->in[i].name;

		if (!name || !is_excluded(t, t->in[i].ip)) {
			i++;
			continue;
		}
		fprintf(stderr, "grelvox: %s is left out, because its address %s is excluded\n",
			name, t->in[i].ip);
		leave_out(t, name);
		i = 0; /* from the start again */
	}
}

static int by_ip(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Takes out what must not be touched and what stands there twice */
void tidy_targets(struct targets *t)
{
	const char **all = take(&t->pool, (t->n + 1) * sizeof(*all));
	/* where it stands in the new list, plus 1 */
	size_t *first = take(&t->pool, (t->n + 1) * sizeof(*first));
	size_t kept = 0;

	leave_out_names(t);
	for (size_t i = 0; i < t->n; i++)
		all[i] = t->in[i].ip;
	qsort(all, t->n, sizeof(*all), by_ip);
	for (size_t i = 0; i < t->n; i++) {
		const char **place = bsearch(&t->in[i].ip, all, t->n, sizeof(*all), by_ip);

		while (place > all && !strcmp(place[-1], *place))
			place--;
		if (first[place - all]) { /* what was said about it holds, in whatever order */
			struct target *same = &t->in[first[place - all] - 1];

			same->single = same->single || t->in[i].single;
			same->name = same->name ? same->name : t->in[i].name;
			continue;
		}
		if (is_excluded(t, t->in[i].ip))
			continue;
		t->in[kept++] = t->in[i];
		first[place - all] = kept;
	}
	t->n = kept;
}

int *read_ports(struct pool *pool, const char *from, size_t *n)
{
	bool *wanted = take(pool, 65536);
	int *out;

	if (!strcmp(from, "-"))
		from = "1-65535";
	for (const char *at = from; *at;) {
		char *end;
		long first = strtol(at, &end, 10), last = first;

		if (!isdigit((unsigned char)*at))
			die("-p: %s is no list of ports", from);
		if (*end == '-') {
			if (!isdigit((unsigned char)end[1]))
				die("-p: %s is no list of ports", from);
			last = strtol(end + 1, &end, 10);
		}
		if (first < 1 || last > 65535 || last < first || (*end && *end != ',') ||
		    (*end == ',' && !end[1]))
			die("-p: %s is no list of ports", from);
		for (; first <= last; first++)
			wanted[first] = true;
		at = end + (*end == ',');
	}
	*n = 0;
	out = take(pool, 65536 * sizeof(*out));
	for (size_t i = 0; i < n_usual_ports; i++) /* the common ones first */
		if (wanted[usual_ports[i]]) {
			out[(*n)++] = usual_ports[i];
			wanted[usual_ports[i]] = false;
		}
	for (int i = 1; i < 65536; i++)
		if (wanted[i])
			out[(*n)++] = i;
	if (!*n)
		die("-p: no port");
	return out;
}
