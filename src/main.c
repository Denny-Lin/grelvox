/* Options, targets and the order of work */
#include "grelvox.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DATA_URL "https://github.com/Denny-Lin/grelvox/releases/download/data/patches.json.gz"
#define WORKERS 32 /* computers at the same time */

static const char help[] =
	"grelvox " VERSION " - sees from the network which security updates are missing\n"
	"\n"
	"  grelvox [options] TARGET...\n"
	"\n"
	"TARGET is an address, a network (192.0.2.0/24), a range (192.0.2.10-20) or a name.\n"
	"Use it only on computers that you own or are allowed to test.\n"
	"\n"
	"Targets\n"
	"  -p PORTS             22,80 or 1-1000 or - for all (default: ports of common services)\n"
	"  -iL FILE             read targets from a file (- is the standard input)\n"
	"  --exclude LIST       never touch these addresses or networks\n"
	"  --excludefile FILE   the same, from a file\n"
	"Questions\n"
	"  --level 1|2          1: only what usual guards do not count (default)\n"
	"                       2: also what can be written down as an attempt or end in a block\n"
	"  --rate N             new connections in a second, of all together (default 200)\n"
	"  --timeout SECONDS    until a port without an answer counts as silent (default 2.5)\n"
	"  --dry-run            only show what would be asked\n"
	"Results\n"
	"  -v                   list each CVE, and what is only possible\n"
	"  -q                   no progress and no hints\n"
	"  -o FILE              also write everything as JSON (- is the standard output)\n"
	"  --exit-code N        end with N if an update is certainly or likely missing\n"
	"Data\n"
	"  --update             get the newest patch data\n"
	"  --data FILE          use this patch data\n"
	"  --save FILE          keep the raw answers\n"
	"  --recheck FILE       judge kept answers again, without asking anybody\n"
	"Other\n"
	"  -h, -V               this help, the version\n"
	"\n"
	"Ends with 0 when done, 2 for a wrong use or a broken file, 3 if a computer was not finished.\n";

struct network {
	int family, bits;
	unsigned char address[16];
};

struct targets {
	struct pool pool;
	struct target {
		const char *ip, *name;
		const char *problem; /* why nobody can look at it, or NULL */
		bool single; /* not only a part of a network */
	} *in;
	size_t n, room;
	struct network *not;
	size_t n_not;
};

/* ---- targets ---- */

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
	if (out->family == AF_INET6 && out->bits >= 96 && !memcmp(out->address, "\0\0\0\0\0\0\0\0\0\0\377\377", 12)) { /* ::ffff:192.0.2.1 is 192.0.2.1 */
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
		add_target(t, (struct target){.ip = words(&t->pool, "%u.%u.%u.%u", i >> 24, i >> 16 & 255, i >> 8 & 255, i & 255), .single = first == last});
		if (i == last)
			break;
	}
}

/* 0.0.0.0/8 and ::, which some systems take for themselves */
static bool is_nobody(const struct network *one)
{
	return !memcmp(one->address, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", one->family == AF_INET ? 1 : 16);
}

static void read_target(struct targets *t, const char *from)
{
	struct network network;
	unsigned a, b, c, d, e;
	char end;

	from = copy(&t->pool, from, strlen(from)).p;
	for (char *at = (char *)from; *at; at++) /* it can stand in a list of somebody else, and comes onto the screen */
		*at = (unsigned char)*at < 32 || *at == 127 ? '?' : *at;
	if (strchr(from, '%'))
		die("%s: an address with a zone is not possible", from);
	if (read_network(from, &network)) {
		if (is_nobody(&network))
			die("%s is no address of a computer", from);
		if (network.family == AF_INET && strchr(from, '/')) {
			uint32_t first = (uint32_t)network.address[0] << 24 | (uint32_t)network.address[1] << 16 | (uint32_t)network.address[2] << 8 | network.address[3];
			uint32_t size = network.bits ? (uint32_t)((uint64_t)1 << (32 - network.bits)) : 0;

			if (network.bits < 16)
				die("%s is too big. Look at it in parts of at most /16.", from);
			first &= ~(size - 1);
			if (network.bits < 31) /* the first and the last are no computers */
				add_range(t, first + 1, first + size - 2);
			else
				add_range(t, first, first + size - 1);
		} else if (strchr(from, '/') && network.bits < 128) {
			die("%s: networks are only possible with IPv4", from);
		} else {
			char ip[INET6_ADDRSTRLEN];

			inet_ntop(network.family, network.address, ip, sizeof(ip));
			add_target(t, (struct target){.ip = words(&t->pool, "%s", ip), .single = true});
		}
		return;
	}
	if (sscanf(from, "%3u.%3u.%3u.%3u-%3u%c", &a, &b, &c, &d, &e, &end) == 5 && a < 256 && b < 256 && c < 256 && d <= e && e < 256) {
		if (!a)
			die("%s is no address of a computer", from);
		add_range(t, a << 24 | b << 16 | c << 8 | d, a << 24 | b << 16 | c << 8 | e);
		return;
	}
	if (strspn(from, "0123456789./-") == strlen(from) || *from == '-')
		die("%s is no address, network or range", from);
	{
		struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *found;
		char ip[NI_MAXHOST];
		int error = getaddrinfo(from, NULL, &hints, &found);

		if (error) { /* the others can still be looked at */
			fprintf(stderr, "grelvox: %s: %s\n", from, gai_strerror(error));
			add_target(t, (struct target){.ip = from, .name = from, .problem = words(&t->pool, "the name has no address: %s", gai_strerror(error)), .single = true});
			return;
		}
		for (struct addrinfo *one = found; one; one = one->ai_next) {
			const char *problem = NULL;

			if (getnameinfo(one->ai_addr, one->ai_addrlen, ip, sizeof(ip), NULL, 0, NI_NUMERICHOST))
				continue;
			if (strchr(ip, '%') || !read_network(ip, &network))
				problem = "an address with a zone is not possible";
			else if (is_nobody(&network))
				problem = "the name leads to no computer";
			else
				inet_ntop(network.family, network.address, ip, sizeof(ip));
			if (problem)
				fprintf(stderr, "grelvox: %s: %s: %s\n", from, ip, problem);
			add_target(t, (struct target){.ip = words(&t->pool, "%s", ip), .name = from, .problem = problem, .single = true});
		}
		freeaddrinfo(found);
	}
}

static void add_not(struct targets *t, const char *from)
{
	struct network one;

	if (!read_network(from, &one))
		die("--exclude: %s is no address or network", from);
	t->not = more(&t->pool, t->not, t->n_not * sizeof(one), (t->n_not + 1) * sizeof(one));
	t->not[t->n_not++] = one;
}

/* Calls "what" for each word of a file; # begins a remark */
static void read_words_of(struct targets *t, const char *path, void (*what)(struct targets *, const char *))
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

static void split(struct targets *t, const char *list, void (*what)(struct targets *, const char *))
{
	char *at = copy(&t->pool, list, strlen(list)).p, *word;

	while ((word = strtok_r(at, ", ", &at)))
		what(t, word);
}

static int by_ip(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Takes out what must not be touched and what stands there twice */
static void tidy(struct targets *t)
{
	const char **all = take(&t->pool, (t->n + 1) * sizeof(*all));
	size_t *first = take(&t->pool, (t->n + 1) * sizeof(*first)); /* where it stands in the new list, plus 1 */
	size_t kept = 0;

	/* A name that leads to an address that must not be touched is left out with all its addresses: they are often the same computer. */
	for (size_t i = 0; i < t->n; i++)
		for (size_t k = 0; t->in[i].name && k < t->n_not; k++)
			if (inside(&t->not[k], t->in[i].ip)) {
				const char *name = t->in[i].name;
				size_t left = 0;

				fprintf(stderr, "grelvox: %s is left out, because its address %s is excluded\n", name, t->in[i].ip);
				for (size_t m = 0; m < t->n; m++)
					if (t->in[m].name != name)
						t->in[left++] = t->in[m];
				t->n = left;
				i = (size_t)-1; /* from the start again */
				break;
			}
	for (size_t i = 0; i < t->n; i++)
		all[i] = t->in[i].ip;
	qsort(all, t->n, sizeof(*all), by_ip);
	for (size_t i = 0; i < t->n; i++) {
		const char **place = bsearch(&t->in[i].ip, all, t->n, sizeof(*all), by_ip);
		bool skip = false;

		while (place > all && !strcmp(place[-1], *place))
			place--;
		if (first[place - all]) { /* what was said about it holds, in whatever order */
			struct target *same = &t->in[first[place - all] - 1];

			same->single = same->single || t->in[i].single;
			same->name = same->name ? same->name : t->in[i].name;
			continue;
		}
		for (size_t k = 0; k < t->n_not; k++)
			skip = skip || inside(&t->not[k], t->in[i].ip);
		if (skip)
			continue;
		t->in[kept++] = t->in[i];
		first[place - all] = kept;
	}
	t->n = kept;
}

static int *read_ports(struct pool *pool, const char *from, size_t *n)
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
		if (first < 1 || last > 65535 || last < first || (*end && *end != ',') || (*end == ',' && !end[1]))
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

/* ---- work ---- */

struct work {
	struct data data;
	struct targets targets;
	struct options options;
	const int *ports, *udp_ports;
	size_t n_ports, n_udp_ports;
	size_t next, finished, findings, written;
	FILE *json, *json_hosts, *saved, *table;
	bool color, verbose, progress, first_saved;
	int failed; /* the error when the results could not be written */
	struct totals totals;
	pthread_mutex_t lock;
};

static void finish(struct work *w, struct host *host, struct verdict verdict)
{
	struct result result = {host, verdict};

	pthread_mutex_lock(&w->lock);
	w->finished++;
	count_result(&result, &w->totals);
	if (w->progress)
		fputs("\r\033[K", stderr);
	if (w->table) {
		print_result(w->table, &result, w->color, w->verbose);
		if (fflush(w->table) && !w->failed)
			w->failed = errno;
	}
	if (w->json)
		write_json_result(w->json, w->json_hosts, &result, &w->findings, w->written++);
	if (w->json && (fflush(w->json) || fflush(w->json_hosts)) && !w->failed)
		w->failed = errno;
	for (size_t i = 0; w->saved && i < host->n; i++) {
		write_answer(w->saved, &host->answers[i], !w->first_saved);
		w->first_saved = true;
	}
	if (w->saved) {
		write_host(w->saved, host, !w->first_saved);
		w->first_saved = true;
		if (fflush(w->saved) && !w->failed)
			w->failed = errno;
	}
	if (w->failed)
		stop_all = true; /* nobody would see the rest */
	if (w->progress && w->finished < w->targets.n)
		fprintf(stderr, "%zu of %zu computers done", w->finished, w->targets.n);
	pthread_mutex_unlock(&w->lock);
}

static void *work_on(void *from)
{
	struct work *w = from;

	for (;;) {
		struct host host = {0};
		struct verdict verdict = {.system = -1};
		size_t i;

		pthread_mutex_lock(&w->lock);
		i = w->next++;
		pthread_mutex_unlock(&w->lock);
		if (i >= w->targets.n)
			return NULL;
		host.ip = w->targets.in[i].ip;
		host.name = w->targets.in[i].name;
		host.single = w->targets.in[i].single;
		host.level = w->options.level;
		if (w->targets.in[i].problem)
			host.unfinished = w->targets.in[i].problem;
		else if (stop_all)
			host.unfinished = "stopped by the user";
		else
			look_at(&host, w->ports, w->n_ports, w->udp_ports, w->n_udp_ports, &w->options);
		if (host.n)
			verdict = see(&host.pool, &w->data, host.answers, host.n);
		finish(w, &host, verdict);
		drop(&host.pool);
	}
}

static void on_signal(int number)
{
	stop_all = true;
	signal(number, SIG_DFL); /* a second one ends at once */
}

static void scan(struct work *w)
{
	pthread_t threads[WORKERS];
	struct rlimit files;
	size_t n = 0;

	if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < 8192) {
		files.rlim_cur = files.rlim_max < 8192 ? files.rlim_max : 8192;
		setrlimit(RLIMIT_NOFILE, &files); /* where this is not allowed, connections wait */
	}
	start_net();
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	for (; n < WORKERS && n < w->targets.n; n++)
		if (pthread_create(&threads[n], NULL, work_on, w))
			break;
	if (!n)
		work_on(w);
	while (n)
		pthread_join(threads[--n], NULL);
}

/* A file without the entries about the computers, for example from before: what answered was open. */
static void list_open(struct host *host)
{
	host->open = take(&host->pool, (host->n + 1) * sizeof(*host->open));
	for (size_t i = 0; i < host->n; i++) {
		bool again = host->answers[i].udp;

		for (size_t k = 0; k < host->n_open; k++)
			again = again || host->open[k] == host->answers[i].port;
		if (!again)
			host->open[host->n_open++] = host->answers[i].port;
	}
}

struct place {
	const struct answer *answer;
	size_t number;
};

static int by_computer(const void *a, const void *b)
{
	const struct place *x = a, *y = b;
	int order = strcmp(x->answer->ip, y->answer->ip);

	return order ? order : x->number < y->number ? -1 : 1;
}

static int by_number(const void *a, const void *b)
{
	const struct place *const *x = a, *const *y = b;

	return (*x)->number < (*y)->number ? -1 : 1;
}

static void recheck_one(struct work *w, const struct place *from, size_t n)
{
	struct host host = {.ip = from->answer->ip, .alive = true, .unsure = true};
	const struct json *about = NULL;

	host.answers = take(&host.pool, n * sizeof(*host.answers));
	for (size_t i = 0; i < n; i++) {
		const struct answer *answer = from[i].answer;

		if (answer->host) {
			about = answer->host;
			continue;
		}
		host.answers[host.n++] = *answer;
		if (answer->error && !host.unfinished)
			host.unfinished = words(&host.pool, "port %d %s", answer->port, answer->error);
	}
	if (about) {
		host.alive = host.n > 0;
		read_host(&host, about);
	} else {
		list_open(&host);
	}
	finish(w, &host, host.n ? see(&host.pool, &w->data, host.answers, host.n) : (struct verdict){.system = -1});
	drop(&host.pool);
}

/* The computers come in the order of the file. */
static void recheck(struct work *w, const struct answer *all, size_t n)
{
	struct pool pool = {0};
	struct place *places = take(&pool, (n + 1) * sizeof(*places));
	const struct place **first = take(&pool, (n + 1) * sizeof(*first));
	size_t n_first = 0;

	for (size_t i = 0; i < n; i++)
		places[i] = (struct place){&all[i], i};
	qsort(places, n, sizeof(*places), by_computer);
	for (size_t i = 0; i < n; i++)
		if (!i || strcmp(places[i].answer->ip, places[i - 1].answer->ip))
			first[n_first++] = &places[i];
	qsort(first, n_first, sizeof(*first), by_number);
	for (size_t i = 0; i < n_first && !stop_all; i++) {
		size_t same = 1;

		while (first[i] + same < places + n && !strcmp(first[i][same].answer->ip, first[i]->answer->ip))
			same++;
		if (same > 10000) /* no computer has so many */
			die("too many answers of one computer in the file");
		recheck_one(w, first[i], same);
	}
	drop(&pool);
}

static void print_bytes(struct bytes data)
{
	for (size_t i = 0; i < data.n && i < 60; i++)
		if (isprint((unsigned char)data.p[i]) && data.p[i] != '\\')
			putchar(data.p[i]);
		else
			printf("\\x%02x", (unsigned char)data.p[i]);
	if (data.n > 60)
		printf("... (%zu bytes)", data.n);
}

static size_t count_udp(const struct work *w)
{
	struct pool pool = {0};
	struct question question;
	size_t n = 0;

	for (size_t i = 0; i < w->n_udp_ports; i++)
		n += question_for_udp(&pool, w->udp_ports[i], &question) && (w->options.level > 1 || !is_careful(w->udp_ports[i], question.name));
	drop(&pool);
	return n;
}

static void dry_run(const struct work *w)
{
	struct pool pool = {0};
	size_t few = 0;

	printf("%zu address%s, at each of them %zu TCP ports. What is asked where a port is open, and at %zu ports with UDP:\n", w->targets.n, w->targets.n == 1 ? "" : "es", w->n_ports, count_udp(w));
	for (size_t i = 0; i < w->n_ports + w->n_udp_ports; i++) {
		bool udp = i >= w->n_ports;
		int port = udp ? w->udp_ports[i - w->n_ports] : w->ports[i];
		struct questions all;
		struct question one;

		if (udp) {
			if (!question_for_udp(&pool, port, &one))
				continue;
			all = (struct questions){&one, 1};
		} else {
			all = questions_for(&pool, w->targets.in[0].ip, port);
		}
		if (!udp && w->n_ports > 1000 && all.n == 1 && all.in[0].n == 1 && all.in[0].steps[0].kind == WAIT) { /* -p - */
			few++;
			continue;
		}
		for (size_t q = 0; q < all.n; q++) {
			if (w->options.level < 2 && is_careful(port, all.in[q].name))
				continue;
			printf("%d/%s  %s\n", port, udp ? "udp" : "tcp", all.in[q].name);
			for (size_t k = 0; w->verbose && k < all.in[q].n; k++) {
				static const char *const kinds[] = {"send ", "wait", "connect again", "start TLS", "start TLS", "send what fits to the answer"};

				printf("    %s", kinds[all.in[q].steps[k].kind]);
				if (all.in[q].steps[k].kind == SEND)
					print_bytes(all.in[q].steps[k].data);
				putchar('\n');
			}
		}
	}
	if (few)
		printf("... and the other %zu ports with TCP only get a connection that waits for a greeting\n", few);
	drop(&pool);
}

/* ---- start ---- */

static char *usual_path(struct pool *pool, bool make)
{
	const char *base = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
	char *folder;

	if (base && *base == '/')
		folder = words(pool, "%s/grelvox", base);
	else if (home && *home)
		folder = words(pool, "%s/.local/share/grelvox", home);
	else
		die("there is no HOME, so please use --data FILE");
	if (make)
		for (char *p = folder + 1; p; *p = '/', p++) {
			p = strchr(p, '/');
			if (p)
				*p = 0;
			if (mkdir(folder, 0755) && errno != EEXIST)
				die("%s: %s", folder, strerror(errno));
			if (!p)
				break;
		}
	return words(pool, "%s/patches.json.gz", folder);
}

static double read_number(const char *option, const char *from, double least, double most)
{
	char *end;
	double out = strtod(from, &end);

	if (end == from || *end || !(out >= least && out <= most))
		die("%s: %s is not a number from %g to %g", option, from, least, most);
	return out;
}

static FILE *open_to_write(const char *path)
{
	FILE *file = fopen(path, "w");

	if (!file)
		die("%s: %s", path, strerror(errno));
	return file;
}

static bool is_same(const char *a, const char *b)
{
	struct stat x, y;

	return a && b && strcmp(a, "-") && strcmp(b, "-") && (!strcmp(a, b) || (!stat(a, &x) && !stat(b, &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino));
}

/* Whether what is written there would stand between the lines on the screen. /dev/null and the like take everything. */
static bool is_stdout(const char *path)
{
	struct stat x, y;

	if (path && (!strcmp(path, "/dev/stdout") || !strcmp(path, "/dev/fd/1")))
		return true;
	return path && !stat(path, &x) && !fstat(STDOUT_FILENO, &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino && (!S_ISCHR(x.st_mode) || isatty(STDOUT_FILENO));
}

static void close_written(const struct work *w, FILE *file, const char *path)
{
	bool failed = ferror(file) != 0;

	errno = 0;
	if ((file == stdout ? fflush(file) : fclose(file)) || failed)
		die("%s: %s", path, strerror(w->failed ? w->failed : errno ? errno : EIO));
}

/* What people are used to from other scanners */
static const char *known_elsewhere(const char *option)
{
	static const struct {
		const char *start, *says;
	} known[] = {
		{"-sV", "it always looks at the versions, so leave -sV out"}, {"-A", "it always looks at the versions and the system, so leave -A out"}, {"-Pn", "it never needs a ping, so leave -Pn out"},
		{"-sn", "it has no mode that only looks who is there"}, {"-sS", "it connects in the normal way and needs no root, so leave -sS out"}, {"-sT", "it always connects this way, so leave -sT out"},
		{"-T", "please use --rate N"}, {"--script", "it has no scripts, all questions are built in: see --dry-run"}, {"-oX", "it writes JSON: -o FILE"}, {"-oN", "it writes JSON: -o FILE"},
		{"-oG", "it writes JSON: -o FILE"}, {"-oA", "it writes JSON: -o FILE"}, {"-F", "only common ports are the default, so leave -F out"},
	};

	for (size_t i = 0; i < sizeof(known) / sizeof(*known); i++)
		if (starts_with(option, known[i].start))
			return known[i].says;
	return NULL;
}

static void warn_if_old(const struct data *data)
{
	struct tm date;
	double days;

	if (!read_day(data->date, &date)) {
		fprintf(stderr, "grelvox: the patch data does not say how old it is\n");
		return;
	}
	days = difftime(time(NULL), timegm(&date)) / 86400;
	if (days > 7)
		fprintf(stderr, "grelvox: the patch data is %.0f days old. Newer repairs are not in it: grelvox --update\n", days);
}

int main(int argc, char **argv)
{
	struct work w = {.options = {.level = 1, .rate = 200, .timeout = 2.5}, .lock = PTHREAD_MUTEX_INITIALIZER};
	struct pool *pool = &w.targets.pool;
	const char *data = NULL, *json = NULL, *save = NULL, *again = NULL, *ports = NULL;
	bool update = false, dry = false, quiet = false, options_end = false, targets_named = false;
	struct answer *answers = NULL;
	size_t n_answers = 0, n_lists = 0;
	const char **lists = take(pool, (size_t)argc * sizeof(*lists));
	int found = 0, end = 0;

	signal(SIGPIPE, SIG_IGN); /* a write then fails, and OpenSSL has no flag against it */
	for (int i = 1; i < argc; i++) {
		const char *option = argv[i], *value = NULL;
		static const char *const with_value[] = {"-p", "-iL", "--exclude", "--excludefile", "--level", "--rate", "--timeout", "-o", "--output", "--exit-code", "--data", "--save", "--recheck"};
		char *equal = NULL;

		if (options_end || *option != '-' || !option[1]) {
			read_target(&w.targets, option);
			targets_named = true;
			continue;
		}
		if (!strcmp(option, "--")) {
			options_end = true;
			continue;
		}
		if (starts_with(option, "--") && (equal = strchr(option, '='))) { /* --rate=100 */
			value = equal + 1;
			option = copy(pool, option, (size_t)(equal - option)).p;
		}
		for (size_t k = 0; !value && k < sizeof(with_value) / sizeof(*with_value); k++)
			if (!strcmp(option, with_value[k])) {
				if (i + 1 >= argc)
					die("%s needs a value", option);
				value = argv[++i];
			}
		if (!strncmp(option, "-p", 2) && option[2] && option[1] != '-') { /* -p22,80 */
			value = option + 2;
			option = "-p";
		}
#define IS(name) (!strcmp(option, name))
		if (IS("-h") || IS("--help")) {
			fputs(help, stdout);
			drop(pool);
			return 0;
		} else if (IS("-V") || IS("--version")) {
			puts("grelvox " VERSION);
			drop(pool);
			return 0;
		} else if (IS("-p")) {
			ports = value;
		} else if (IS("-iL")) {
			lists[n_lists++] = value;
			read_words_of(&w.targets, value, read_target);
			targets_named = true;
		} else if (IS("--exclude") && value) {
			split(&w.targets, value, add_not);
		} else if (IS("--excludefile") && value) {
			lists[n_lists++] = value;
			read_words_of(&w.targets, value, add_not);
		} else if (IS("--level") && value) {
			if (strcmp(value, "1") && strcmp(value, "2"))
				die("--level: %s is not 1 or 2", value);
			w.options.level = *value - '0';
		} else if (IS("--rate") && value) {
			w.options.rate = read_number(option, value, 0.01, 100000);
		} else if (IS("--timeout") && value) {
			w.options.timeout = read_number(option, value, 0.1, 60);
		} else if ((IS("-o") || IS("--output")) && value) {
			json = value;
		} else if (IS("--exit-code") && value) {
			found = (int)read_number(option, value, 0, 255);
		} else if (IS("--data") && value) {
			data = value;
		} else if (IS("--save") && value) {
			save = value;
		} else if (IS("--recheck") && value) {
			again = value;
		} else if (IS("--update") && !equal) {
			update = true;
		} else if (IS("--dry-run") && !equal) {
			dry = true;
		} else if (IS("-v") || IS("--verbose")) {
			w.verbose = true;
		} else if (IS("-q") || IS("--quiet")) {
			quiet = true;
		} else {
			const char *says = known_elsewhere(option);

			die("%s: %s", option, says ? says : "unknown option, see grelvox -h");
		}
	}
	if (update) {
		char *path = data ? copy(pool, data, strlen(data)).p : usual_path(pool, true);
		const char *url = getenv("GRELVOX_DATA_URL");

		if (!quiet)
			fprintf(stderr, "Getting the patch data...\n");
		if (!update_data(url && *url ? url : DATA_URL, path))
			return 3;
		data = path;
		if (!targets_named && !again) {
			drop(pool);
			return 0;
		}
	}
	if (!targets_named && !again) {
		fputs(help, stderr);
		return 2;
	}
	if (again && dry)
		die("--recheck asks nobody, so there is nothing to show with --dry-run");
	if (is_same(json, save) || is_same(json, again) || is_same(save, again) || is_same(json, data) || is_same(save, data))
		die("-o, --save, --recheck and --data need different files");
	for (size_t i = 0; i < n_lists; i++)
		if (is_same(json, lists[i]) || is_same(save, lists[i]))
			die("%s is a list that was read, so nothing is written there", lists[i]);
	if ((save && !strcmp(save, "-")) || is_stdout(save))
		die("--save needs a file");
	if (is_stdout(json))
		json = "-";
	if (targets_named && again)
		die("--recheck asks nobody, so it takes no targets");
	tidy(&w.targets);
	if (!w.targets.n && !again)
		die("no target is left");
	w.ports = ports ? read_ports(pool, ports, &w.n_ports) : usual_ports;
	w.udp_ports = ports ? w.ports : usual_udp_ports;
	w.n_ports = ports ? w.n_ports : n_usual_ports;
	w.n_udp_ports = ports ? w.n_ports : n_usual_udp_ports;
	if (dry) {
		dry_run(&w);
		drop(pool);
		return 0;
	}
	if (!data) {
		data = usual_path(pool, false);
		if (access(data, R_OK))
			die("there is no patch data yet. Get it with: grelvox --update");
	}
	load_data(&w.data, data);
	if (!quiet)
		warn_if_old(&w.data);
	if (again) /* before the new files begin */
		answers = read_answers_file(pool, again, &n_answers);
	w.table = json && !strcmp(json, "-") ? NULL : stdout;
	w.color = isatty(STDOUT_FILENO) && !getenv("NO_COLOR");
	w.progress = !quiet && !again && isatty(STDERR_FILENO);
	if (json) {
		w.json = strcmp(json, "-") ? open_to_write(json) : stdout;
		w.json_hosts = tmpfile();
		if (!w.json_hosts)
			die("cannot make a temporary file: %s", strerror(errno));
		write_json_start(w.json, w.data.date, again ? 0 : w.options.level);
	}
	if (save)
		w.saved = open_to_write(save);
	if (is_same(json, save)) /* two names of one new file */
		die("-o and --save need different files");
	if (again)
		recheck(&w, answers, n_answers);
	else
		scan(&w);
	if (w.json) {
		write_json_end(w.json, w.json_hosts, !stop_all);
		close_written(&w, w.json, json);
	}
	if (w.saved) {
		fputs(w.first_saved ? "\n]\n" : "[]\n", w.saved);
		close_written(&w, w.saved, save);
	}
	if (w.table) {
		print_totals(w.table, &w.totals);
		close_written(&w, stdout, "standard output");
	}
	end = w.totals.unfinished ? 3 : 0;
	if (found && w.totals.certain + w.totals.likely)
		end = found;
	drop(&w.data.pool);
	drop(pool);
	return end;
}
