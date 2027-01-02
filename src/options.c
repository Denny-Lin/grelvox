/* Reads the options. They are named as in the scanners that most people use */
#include "work.h"

#include <stdlib.h>
#include <string.h>

const char help[] =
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

static double read_number(const char *option, const char *from, double least, double most)
{
	char *end;
	double out = strtod(from, &end);

	if (end == from || *end || !(out >= least && out <= most))
		die("%s: %s is not a number from %g to %g", option, from, least, most);
	return out;
}

/* What people are used to from other scanners */
static const char *known_elsewhere(const char *option)
{
	static const struct {
		const char *start, *says;
	} known[] = {
		{ "-sV", "it always looks at the versions, so leave -sV out" },
		{ "-A", "it always looks at the versions and the system, so leave -A out" },
		{ "-Pn", "it never needs a ping, so leave -Pn out" },
		{ "-sn", "it has no mode that only looks who is there" },
		{ "-sS", "it connects in the normal way and needs no root, so leave -sS out" },
		{ "-sT", "it always connects this way, so leave -sT out" },
		{ "-T", "please use --rate N" },
		{ "--script", "it has no scripts, all questions are built in: see --dry-run" },
		{ "-oX", "it writes JSON: -o FILE" },
		{ "-oN", "it writes JSON: -o FILE" },
		{ "-oG", "it writes JSON: -o FILE" },
		{ "-oA", "it writes JSON: -o FILE" },
		{ "-F", "only common ports are the default, so leave -F out" },
	};

	for (size_t i = 0; i < sizeof(known) / sizeof(*known); i++)
		if (starts_with(option, known[i].start))
			return known[i].says;
	return NULL;
}

static bool needs_value(const char *option)
{
	static const char *const with_value[] = {
		"-p",	  "-iL",       "--exclude", "--excludefile", "--level",
		"--rate", "--timeout", "-o",	    "--output",	     "--exit-code",
		"--data", "--save",    "--recheck",
	};

	for (size_t i = 0; i < sizeof(with_value) / sizeof(*with_value); i++)
		if (!strcmp(option, with_value[i]))
			return true;
	return false;
}

#define IS(name) (!strcmp(option, name))

static void set_level(struct work *w, const char *value)
{
	if (strcmp(value, "1") && strcmp(value, "2"))
		die("--level: %s is not 1 or 2", value);
	w->options.level = *value - '0';
}

/* An option with a value. All that stand in needs_value() are here. */
static void set_value(struct request *r, struct work *w, const char *option, const char *value)
{
	if (IS("-p"))
		r->ports = value;
	else if (IS("-iL") || IS("--excludefile"))
		r->lists[r->n_lists++] = value;
	else if (IS("--level"))
		set_level(w, value);
	else if (IS("--rate"))
		w->options.rate = read_number(option, value, 0.01, 100000);
	else if (IS("--timeout"))
		w->options.timeout = read_number(option, value, 0.1, 60);
	else if (IS("-o") || IS("--output"))
		r->json = value;
	else if (IS("--exit-code"))
		r->found = (int)read_number(option, value, 0, 255);
	else if (IS("--data"))
		r->data = value;
	else if (IS("--save"))
		r->save = value;
	else if (IS("--recheck"))
		r->again = value;

	if (IS("-iL")) {
		read_words_of(&w->targets, value, read_target);
		r->targets_named = true;
	}
	if (IS("--exclude"))
		read_list(&w->targets, value, add_not);
	if (IS("--excludefile"))
		read_words_of(&w->targets, value, add_not);
}

static void set_switch(struct request *r, struct work *w, const char *option, bool has_value)
{
	const char *says;

	if (IS("--update") && !has_value) {
		r->update = true;
	} else if (IS("--dry-run") && !has_value) {
		r->dry = true;
	} else if (IS("-v") || IS("--verbose")) {
		w->verbose = true;
	} else if (IS("-q") || IS("--quiet")) {
		r->quiet = true;
	} else {
		says = known_elsewhere(option);
		die("%s: %s", option, says ? says : "unknown option, see grelvox -h");
	}
}

/* False: the user only wanted the help or the version, and has it now. */
bool read_options(struct request *r, struct work *w, int argc, char **argv)
{
	struct pool *pool = &w->targets.pool;
	bool options_end = false;

	r->lists = take(pool, (size_t)argc * sizeof(*r->lists));
	for (int i = 1; i < argc; i++) {
		const char *option = argv[i], *value = NULL, *equal;

		if (options_end || *option != '-' || !option[1]) {
			read_target(&w->targets, option);
			r->targets_named = true;
			continue;
		}
		if (IS("--")) {
			options_end = true;
			continue;
		}
		equal = starts_with(option, "--") ? strchr(option, '=') : NULL;
		if (equal) { /* --rate=100 */
			value = equal + 1;
			option = copy(pool, option, (size_t)(equal - option)).p;
		} else if (!strncmp(option, "-p", 2) && option[2]) { /* -p22,80 */
			value = option + 2;
			option = "-p";
		}
		if (IS("-h") || IS("--help")) {
			fputs(help, stdout);
			return false;
		}
		if (IS("-V") || IS("--version")) {
			puts("grelvox " VERSION);
			return false;
		}
		if (!needs_value(option)) {
			set_switch(r, w, option, equal != NULL);
			continue;
		}
		if (!value && ++i >= argc)
			die("%s needs a value", option);
		set_value(r, w, option, value ? value : argv[i]);
	}
	return true;
}
