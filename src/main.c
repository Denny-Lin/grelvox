/* The order of work, and the files that are read and written */
#include "work.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DATA_URL "https://github.com/Denny-Lin/grelvox/releases/download/data/patches.json.gz"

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

static FILE *open_to_write(const char *path)
{
	FILE *file = fopen(path, "w");

	if (!file)
		die("%s: %s", path, strerror(errno));
	return file;
}

static bool is_dash(const char *path)
{
	return path && !strcmp(path, "-");
}

/* Looks at a file, also if it is already open. */
static bool stat_of(const char *path, struct stat *out)
{
	int number;

	if (sscanf(path, "/dev/fd/%d", &number) == 1)
		return !fstat(number, out);
	return !stat(path, out);
}

/* Whether the shell opened this file for us, as the input (<) or the output (>>). The input has
 * many names, such as /dev/stdin. */
static bool is_open_as(const char *path, int number)
{
	struct stat x, y;

	return path && stat_of(path, &x) && !fstat(number, &y) && S_ISREG(x.st_mode) &&
	       x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}

/* Nothing is lost if a terminal or /dev/null is there two times. */
static bool is_same(const char *a, const char *b)
{
	struct stat x, y;
	bool is_there;

	if (!a || !b)
		return false;
	is_there = stat_of(a, &x);
	if (is_there && S_ISCHR(x.st_mode))
		return false;
	return !strcmp(a, b) ||
	       (is_there && stat_of(b, &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino);
}

/* Whether what is written there would stand between the lines on the screen. /dev/null and the like
 * take everything. */
static bool is_stdout(const char *path)
{
	struct stat x, y;

	if (path && (!strcmp(path, "/dev/stdout") || !strcmp(path, "/dev/fd/1")))
		return true;
	return path && !stat(path, &x) && !fstat(STDOUT_FILENO, &y) && x.st_dev == y.st_dev &&
	       x.st_ino == y.st_ino && (!S_ISCHR(x.st_mode) || isatty(STDOUT_FILENO));
}

/* If the output is closed, the next file would get its number, and the table would go into that
 * file. Now each write there fails, and each read from a closed input. Returns whether the output
 * was closed. */
static bool fill_closed(void)
{
	bool no_output = fcntl(STDOUT_FILENO, F_GETFD) < 0;

	for (int number = STDIN_FILENO; number <= STDERR_FILENO; number++)
		if (fcntl(number, F_GETFD) < 0 &&
		    open("/dev/null", number == STDIN_FILENO ? O_WRONLY : O_RDONLY) < 0)
			exit(2);
	return no_output;
}

static void close_written(const struct work *w, FILE *file, const char *path)
{
	bool failed = ferror(file) != 0;

	errno = 0;
	if ((file == stdout ? fflush(file) : fclose(file)) || failed)
		die("%s: %s", path, strerror(w->failed ? w->failed : errno ? errno : EIO));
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
		fprintf(stderr,
			"grelvox: the patch data is %.0f days old. Newer repairs are not in it: grelvox --update\n",
			days);
}

/* Gets the newest patch data. False: it did not come. */
static bool update(const struct request *r)
{
	const char *url = getenv("GRELVOX_DATA_URL");

	if (!r->quiet)
		fprintf(stderr, "Getting the patch data...\n");
	return update_data(url && *url ? url : DATA_URL, r->data);
}

/* A dry run needs no patch data. */
static void choose_data(struct request *r, struct pool *pool)
{
	if (r->data || (r->dry && !r->update))
		return;
	r->data = usual_path(pool, r->update);
	r->usual = true;
}

/* No file is written that is also read, or two times at once. */
static void check_files(const struct request *r, struct pool *pool)
{
	const char *json = is_dash(r->json) ? NULL : r->json; /* that is the screen */
	/* an update writes there first */
	const char *part = r->update ? words(pool, "%s.part", r->data) : NULL;
	const char *files[] = { json, r->save, r->again, r->data, part };
	const size_t n = sizeof(files) / sizeof(*files);

	for (size_t a = 0; a < n; a++)
		for (size_t b = 0; b < a; b++)
			if (is_same(files[a], files[b]))
				die("-o, --save, --recheck and --data need different files");
	if (is_open_as(json, STDIN_FILENO) || is_open_as(r->save, STDIN_FILENO) ||
	    (r->update && (is_open_as(r->data, STDIN_FILENO) || is_open_as(part, STDIN_FILENO))))
		die("the standard input is a file, so nothing is written there");
	if (is_open_as(r->again, STDOUT_FILENO) || is_open_as(r->data, STDOUT_FILENO))
		die("the output goes into a file that is read, so nothing is written there");
	for (size_t i = 0; i < r->n_lists; i++) {
		const char *list = r->lists[i];

		if (is_dash(list)) /* that is the input */
			continue;
		if (is_same(json, list) || is_same(r->save, list) || is_same(part, list) ||
		    (r->update && is_same(r->data, list)) || is_open_as(list, STDOUT_FILENO))
			die("%s is a list that was read, so nothing is written there", list);
	}
}

static void check_request(struct request *r, struct pool *pool)
{
	if (r->again && r->dry)
		die("--recheck asks nobody, so there is nothing to show with --dry-run");
	/* "-" is the screen for -o and the input for the lists, so it must not be a file here */
	if (is_dash(r->save) || is_dash(r->again) || is_dash(r->data))
		die("--save, --recheck and --data need a file. One that is called \"-\" is ./-");
	check_files(r, pool);
	if (is_stdout(r->save))
		die("--save needs a file");
	if (is_stdout(r->json))
		r->json = "-";
	if (r->targets_named && r->again)
		die("--recheck asks nobody, so it takes no targets");
}

static void choose_ports(struct work *w, const char *ports)
{
	if (ports) {
		w->ports = w->udp_ports = read_ports(&w->targets.pool, ports, &w->n_ports);
		w->n_udp_ports = w->n_ports;
		return;
	}
	w->ports = usual_ports;
	w->n_ports = n_usual_ports;
	w->udp_ports = usual_udp_ports;
	w->n_udp_ports = n_usual_udp_ports;
}

static void open_data(struct work *w, const struct request *r)
{
	if (r->usual && access(r->data, R_OK))
		die("there is no patch data yet. Get it with: grelvox --update");
	load_data(&w->data, r->data);
	warn_if_less(&w->data);
	if (!r->quiet)
		warn_if_old(&w->data);
}

static void open_results(struct work *w, const struct request *r)
{
	bool to_screen = r->json && !strcmp(r->json, "-");

	w->table = to_screen || (r->no_output && r->json) ? NULL : stdout;
	w->color = isatty(STDOUT_FILENO) && !getenv("NO_COLOR");
	w->progress = !r->quiet && !r->again && isatty(STDERR_FILENO);
	if (r->json) {
		w->json = to_screen ? stdout : open_to_write(r->json);
		w->json_hosts = tmpfile();
		if (!w->json_hosts)
			die("cannot make a temporary file: %s", strerror(errno));
		write_json_start(w->json, w->data.date, r->again ? 0 : w->options.level);
	}
	if (r->save)
		w->saved = open_to_write(r->save);
	if (!to_screen && is_same(r->json, r->save)) /* two names of one new file */
		die("-o and --save need different files");
}

static void close_results(struct work *w, const struct request *r)
{
	if (w->json) {
		write_json_end(w->json, w->json_hosts, !stop_all);
		close_written(w, w->json, r->json);
	}
	if (w->saved) {
		fputs(w->first_saved ? "\n]\n" : "[]\n", w->saved);
		close_written(w, w->saved, r->save);
	}
	if (w->table) {
		print_totals(w->table, &w->totals);
		close_written(w, stdout, "standard output");
	}
}

/* What the program ends with */
static int result_of(const struct work *w, const struct request *r)
{
	if (r->found && w->totals.certain + w->totals.likely)
		return r->found;
	return w->totals.unfinished ? 3 : 0;
}

static int run(struct work *w, struct request *r)
{
	struct pool *pool = &w->targets.pool;
	struct answer *answers = NULL;
	size_t n_answers = 0;

	if (!r->targets_named && !r->again && !r->update) {
		fputs(help, stderr);
		return 2;
	}
	choose_data(r, pool);
	check_request(r, pool);
	if (r->update && !update(r))
		return 3;
	if (!r->targets_named && !r->again)
		return 0;
	/* a new file can have two names, and nobody sees it before it is there */
	check_files(r, pool);
	tidy_targets(&w->targets);
	if (!w->targets.n && !r->again)
		die("no target is left");
	choose_ports(w, r->ports);
	if (r->dry) {
		dry_run(w);
		return 0;
	}
	open_data(w, r);
	if (r->again) /* before the new files begin */
		answers = read_answers_file(pool, r->again, &n_answers);
	open_results(w, r);
	if (r->again)
		recheck(w, answers, n_answers);
	else
		scan(w);
	close_results(w, r);
	return result_of(w, r);
}

int main(int argc, char **argv)
{
	struct work w = { .options = { .level = 1, .rate = 200, .timeout = 2.5 },
			  .lock = PTHREAD_MUTEX_INITIALIZER };
	struct request r = { 0 };
	int end = 0;

	r.no_output = fill_closed();
	signal(SIGPIPE, SIG_IGN); /* a write then fails, and OpenSSL has no flag against it */
	if (read_options(&r, &w, argc, argv))
		end = run(&w, &r);
	drop(&w.data.pool);
	drop(&w.targets.pool);
	return end;
}
