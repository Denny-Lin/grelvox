/* Memory, bytes and patterns */
#define PCRE2_CODE_UNIT_WIDTH 8
#include "grelvox.h"

#include <pcre2.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

const char *remove_if_dying;

size_t letter(const char *from, unsigned *code)
{
	static const unsigned least[] = { 0, 0, 0x80, 0x800, 0x10000 };
	const unsigned char *p = (const unsigned char *)from;
	size_t n = p[0] < 0x80		       ? 1 :
		   p[0] >= 0xc2 && p[0] < 0xe0 ? 2 :
		   p[0] >= 0xe0 && p[0] < 0xf0 ? 3 :
		   p[0] >= 0xf0 && p[0] < 0xf5 ? 4 :
						 0;

	*code = n < 2 ? p[0] : p[0] & (0x7f >> n);
	for (size_t i = 1; i < n; i++) {
		if ((p[i] & 0xc0) != 0x80)
			n = 0;
		*code = *code << 6 | (p[i] & 0x3f);
	}
	if (n && *code >= least[n] && *code < 0x110000 && !(*code >= 0xd800 && *code < 0xe000))
		return n;
	*code = p[0];
	return 0;
}

/* Signs that steer the screen, or turn the direction of the text or are not seen */
void clean(char *from)
{
	while (*from) {
		unsigned c;
		size_t n = letter(from, &c);

		if (!n || c < 32 || (c >= 127 && c < 160) || c == 0xad || c == 0x61c ||
		    c == 0x180e || c == 0x200b || c == 0x200e || c == 0x200f ||
		    (c >= 0x2028 && c < 0x202f) || (c >= 0x2060 && c < 0x2070) || c == 0xfeff ||
		    (c >= 0xe0000 && c < 0xe1000))
			memset(from, '?', n ? n : 1);
		from += n ? n : 1;
	}
}

void die(const char *format, ...)
{
	char line[2000];
	va_list args;

	va_start(args, format);
	vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	clean(line);
	fprintf(stderr, "grelvox: %s\n", line);
	if (remove_if_dying)
		unlink(remove_if_dying);
	exit(remove_if_dying ? 3 : 2);
}

struct block {
	struct block *before;
	size_t used, room;
	_Alignas(16) char in[];
};

void *take(struct pool *pool, size_t size)
{
	struct block *block = pool->last;
	void *out;

	if (size > SIZE_MAX / 2)
		die("too much memory wanted");
	size = (size + 15) & ~(size_t)15;
	if (!block || block->room - block->used < size) {
		size_t room = size > 65536 ? size : 65536;

		block = calloc(1, sizeof(*block) + room);
		if (!block)
			die("out of memory");
		block->room = room;
		block->before = pool->last;
		pool->last = block;
	}
	out = block->in + block->used;
	block->used += size;
	return out;
}

void *more(struct pool *pool, void *old, size_t had, size_t wanted)
{
	void *out = take(pool, wanted);

	if (had)
		memcpy(out, old, had);
	return out;
}

void drop(struct pool *pool)
{
	while (pool->last) {
		struct block *before = pool->last->before;

		free(pool->last);
		pool->last = before;
	}
}

void hand_over(struct pool *from, struct pool *to)
{
	struct block *first = from->last;

	if (!first)
		return;
	while (first->before)
		first = first->before;
	first->before = to->last;
	to->last = from->last;
	from->last = NULL;
}

struct bytes bytes(const char *from)
{
	return (struct bytes){ (char *)from, strlen(from) };
}

struct bytes copy(struct pool *pool, const void *from, size_t n)
{
	struct bytes out = { take(pool, n + 1), n };

	if (n)
		memcpy(out.p, from, n);
	return out;
}

char *words(struct pool *pool, const char *format, ...)
{
	va_list args, again;
	char *out;
	int n;

	va_start(args, format);
	va_copy(again, args);
	n = vsnprintf(NULL, 0, format, args);
	va_end(args);
	if (n < 0)
		die("cannot write a text");
	out = take(pool, (size_t)n + 1);
	vsnprintf(out, (size_t)n + 1, format, again);
	va_end(again);
	return out;
}

void put(struct text *text, const void *from, size_t n)
{
	if (text->room - text->n < n + 1 || !text->p) {
		size_t room = (text->n + n + 1) * 2;

		text->p = more(text->pool, text->p, text->n, room);
		text->room = room;
	}
	if (n)
		memcpy(text->p + text->n, from, n);
	text->n += n;
	text->p[text->n] = 0;
}

void put_words(struct text *text, const char *from)
{
	put(text, from, strlen(from));
}

void put_number(struct text *text, uint64_t number, int size, bool big)
{
	unsigned char out[8];

	for (int i = 0; i < size; i++)
		out[big ? size - 1 - i : i] = (unsigned char)(number >> (8 * i));
	put(text, out, (size_t)size);
}

struct bytes done(struct text *text)
{
	put(text, "", 0);
	return (struct bytes){ text->p, text->n };
}

struct bytes unbase64(struct pool *pool, const char *from, size_t n)
{
	struct bytes out = { take(pool, n / 4 * 3 + 4), 0 };
	unsigned value = 0;
	int bits = 0;

	for (size_t i = 0; i < n; i++) {
		int c = (unsigned char)from[i];
		int v = c >= 'A' && c <= 'Z' ? c - 'A' :
			c >= 'a' && c <= 'z' ? c - 'a' + 26 :
			c >= '0' && c <= '9' ? c - '0' + 52 :
			c == '+'	     ? 62 :
			c == '/'	     ? 63 :
					       -1;

		if (v < 0)
			continue;
		value = (value << 6 | (unsigned)v) & 0xffffff;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.p[out.n++] = (char)(value >> bits);
		}
	}
	out.p[out.n] = 0;
	return out;
}

struct bytes base64(struct pool *pool, struct bytes from)
{
	static const char signs[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	struct bytes out = { take(pool, (from.n + 2) / 3 * 4 + 1), 0 };

	for (size_t i = 0; i < from.n; i += 3) {
		size_t left = from.n - i;
		unsigned v = (unsigned)(unsigned char)from.p[i] << 16;

		if (left > 1)
			v |= (unsigned)(unsigned char)from.p[i + 1] << 8;
		if (left > 2)
			v |= (unsigned char)from.p[i + 2];
		out.p[out.n++] = signs[v >> 18];
		out.p[out.n++] = signs[v >> 12 & 63];
		out.p[out.n++] = left > 1 ? signs[v >> 6 & 63] : '=';
		out.p[out.n++] = left > 2 ? signs[v & 63] : '=';
	}
	return out;
}

/* Patterns are made ready once and kept, by the text itself: a pattern can stand in several tables.
 */
struct ready {
	struct ready *next;
	const char *pattern;
	pcre2_code *code;
};

static struct ready *ready[4096];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static pcre2_code *compiled(const char *pattern)
{
	uint32_t hash = 2166136261u;
	struct ready *one;

	for (const char *p = pattern; *p; p++)
		hash = (hash ^ (unsigned char)*p) * 16777619u;
	hash %= sizeof(ready) / sizeof(*ready);
	pthread_mutex_lock(&lock);
	for (one = ready[hash]; one; one = one->next)
		if (!strcmp(one->pattern, pattern))
			break;
	if (!one) {
		pcre2_compile_context *context = pcre2_compile_context_create(NULL);
		PCRE2_SIZE where;
		int error;

		one = calloc(1, sizeof(*one));
		if (!one || !context)
			die("out of memory");
		pcre2_set_newline(context, PCRE2_NEWLINE_LF);
		one->pattern = strdup(pattern);
		one->code = pcre2_compile((PCRE2_SPTR)pattern, PCRE2_ZERO_TERMINATED, PCRE2_DOTALL,
					  &error, &where, context);
		if (!one->code || !one->pattern)
			die("wrong pattern at %zu: %s", (size_t)where, pattern);
		pcre2_jit_compile(one->code, PCRE2_JIT_COMPLETE); /* only faster, so it may fail */
		pcre2_compile_context_free(context);
		one->next = ready[hash];
		ready[hash] = one;
	}
	pthread_mutex_unlock(&lock);
	return one->code;
}

bool find(const char *pattern, struct bytes in, size_t at, struct match *match)
{
	pcre2_code *code = compiled(pattern);
	pcre2_match_data *data = pcre2_match_data_create_from_pattern(code, NULL);
	pcre2_match_context *context = pcre2_match_context_create(NULL);
	int n;

	if (!data || !context)
		die("out of memory");
	/* A server can send anything. An answer that takes this much work is no match. */
	pcre2_set_match_limit(context, 5000000);
	n = pcre2_match(code, (PCRE2_SPTR)(in.p ? in.p : ""), in.n, at, 0, data, context);
	if (n == PCRE2_ERROR_JIT_STACKLIMIT) /* the quick way has little room for long texts */
		n = pcre2_match(code, (PCRE2_SPTR)(in.p ? in.p : ""), in.n, at, PCRE2_NO_JIT, data,
				context);
	if (n > 0 && match) {
		const PCRE2_SIZE *ends = pcre2_get_ovector_pointer(data);

		memset(match, 0, sizeof(*match));
		for (int i = 0; i < n && i < GROUPS; i++)
			if (ends[2 * i] != PCRE2_UNSET) {
				match->has[i] = true;
				match->from[i] = ends[2 * i];
				match->to[i] = ends[2 * i + 1];
			}
	}
	pcre2_match_data_free(data);
	pcre2_match_context_free(context);
	return n > 0;
}

bool has(const char *pattern, struct bytes in)
{
	return find(pattern, in, 0, NULL);
}

char *group(struct pool *pool, struct bytes in, const struct match *match, int number)
{
	return match->has[number] ? copy(pool, in.p + match->from[number],
					 match->to[number] - match->from[number])
					    .p :
				    take(pool, 1);
}

bool starts_with(const char *from, const char *begin)
{
	return !strncmp(from, begin, strlen(begin));
}

double now(void)
{
	struct timespec time;

	clock_gettime(CLOCK_MONOTONIC, &time);
	return (double)time.tv_sec + (double)time.tv_nsec / 1e9;
}
