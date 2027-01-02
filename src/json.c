/* Reads and writes JSON */
#include "grelvox.h"

#include <stdlib.h>
#include <string.h>

struct reader {
	struct pool *pool;
	const char *p, *end, *why;
	int depth;
	size_t values;
};

static void skip(struct reader *r)
{
	while (r->p < r->end && (*r->p == ' ' || *r->p == '\n' || *r->p == '\r' || *r->p == '\t'))
		r->p++;
}

static bool fail(struct reader *r, const char *why)
{
	if (!r->why)
		r->why = why;
	return false;
}

static int hex4(struct reader *r)
{
	int out = 0;

	if (r->end - r->p < 4)
		return -1;
	for (int i = 0; i < 4; i++) {
		int c = (unsigned char)*r->p++;
		int v = c >= '0' && c <= '9'		   ? c - '0' :
			(c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 :
							     -1;

		if (v < 0)
			return -1;
		out = out << 4 | v;
	}
	return out;
}

static size_t utf8(char *to, unsigned c)
{
	if (c < 0x80) {
		to[0] = (char)c;
		return 1;
	}
	if (c < 0x800) {
		to[0] = (char)(0xc0 | c >> 6);
		to[1] = (char)(0x80 | (c & 63));
		return 2;
	}
	if (c < 0x10000) {
		to[0] = (char)(0xe0 | c >> 12);
		to[1] = (char)(0x80 | (c >> 6 & 63));
		to[2] = (char)(0x80 | (c & 63));
		return 3;
	}
	to[0] = (char)(0xf0 | c >> 18);
	to[1] = (char)(0x80 | (c >> 12 & 63));
	to[2] = (char)(0x80 | (c >> 6 & 63));
	to[3] = (char)(0x80 | (c & 63));
	return 4;
}

/* The end of a text, behind its first ", or NULL */
static const char *end_of_words(const struct reader *r)
{
	const char *p = r->p;

	while (p < r->end && *p != '"')
		p += *p == '\\' ? 2 : 1;
	return p < r->end ? p : NULL;
}

/* What \u stands for, which can be two of them for one letter, or -1 */
static int read_letter(struct reader *r)
{
	int v = hex4(r), low;

	if (v >= 0xd800 && v < 0xdc00 && r->end - r->p > 6 && r->p[0] == '\\' && r->p[1] == 'u') {
		r->p += 2;
		low = hex4(r);
		return low >= 0xdc00 && low < 0xe000 ?
			       0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00) :
			       -1;
	}
	return v >= 0xd800 && v < 0xe000 ? -1 : v;
}

/* What stands for a sign, behind a \. Moves "to" behind the sign. */
static bool read_escaped(struct reader *r, char **to)
{
	static const char from[] = "\"\\/bfnrt", signs[] = "\"\\/\b\f\n\r\t";
	char c = *r->p++;
	const char *which = c ? strchr(from, c) : NULL;
	int letter;

	if (which) {
		*(*to)++ = signs[which - from];
		return true;
	}
	if (c != 'u')
		return fail(r, "a wrong sign after \\");
	letter = read_letter(r);
	if (letter < 0)
		return fail(r, "a wrong \\u");
	*to += utf8(*to, (unsigned)letter);
	return true;
}

static bool read_words(struct reader *r, struct bytes *out)
{
	const char *close;
	char *to;

	if (r->p >= r->end || *r->p != '"')
		return fail(r, "a text was expected");
	r->p++;
	close = end_of_words(r);
	if (!close)
		return fail(r, "a text does not end");
	/* what stands for a sign is never shorter than the sign */
	out->p = to = take(r->pool, (size_t)(close - r->p) + 1);
	while (r->p < close) {
		char c = *r->p++;

		if ((unsigned char)c < 32)
			return fail(r, "a control sign in a text");
		if (c != '\\')
			*to++ = c;
		else if (!read_escaped(r, &to))
			return false;
	}
	r->p = close + 1;
	out->n = (size_t)(to - out->p);
	return true;
}

static bool read_number(struct reader *r, struct json *out)
{
	char number[64], *end;
	size_t n = 0;

	while (r->p < r->end && n < sizeof(number) - 1 && *r->p && strchr("+-.eE0123456789", *r->p))
		number[n++] = *r->p++;
	number[n] = 0;
	out->kind = NUMBER;
	out->number = strtod(number, &end);
	return *end ? fail(r, "a wrong number") : true;
}

/* false, true or null */
static bool read_name(struct reader *r, struct json *out)
{
	static const char *const names[] = { "false", "true", "null" };

	for (int i = 0; i < 3; i++) {
		size_t n = strlen(names[i]);

		if ((size_t)(r->end - r->p) >= n && !memcmp(r->p, names[i], n)) {
			out->kind = i == 2 ? NOTHING : BOOLEAN;
			out->number = i == 1;
			r->p += n;
			return true;
		}
	}
	return fail(r, "an unknown sign");
}

/* Goes on if "wanted" stands here */
static bool passes(struct reader *r, char wanted)
{
	skip(r);
	if (r->p >= r->end || *r->p != wanted)
		return false;
	r->p++;
	return true;
}

static bool read_value(struct reader *r, struct json *out);

/* One more value of a list, or a name and its value of an object */
static bool read_member(struct reader *r, struct json *out, size_t *room)
{
	if (out->n == *room) {
		size_t wanted = *room ? *room * 2 : 4;

		out->in =
			more(r->pool, out->in, *room * sizeof(*out->in), wanted * sizeof(*out->in));
		if (out->kind == OBJECT)
			out->names = more(r->pool, out->names, *room * sizeof(*out->names),
					  wanted * sizeof(*out->names));
		*room = wanted;
	}
	skip(r);
	if (out->kind == OBJECT) {
		if (!read_words(r, &out->names[out->n]))
			return false;
		if (!passes(r, ':'))
			return fail(r, "a : was expected");
	}
	return read_value(r, &out->in[out->n++]);
}

static bool read_members(struct reader *r, struct json *out)
{
	char close = out->kind == LIST ? ']' : '}';
	size_t room = 0;

	if (++r->depth > 50)
		return fail(r, "too many levels");
	r->p++;
	if (!passes(r, close)) {
		do {
			if (!read_member(r, out, &room))
				return false;
		} while (passes(r, ','));
		if (!passes(r, close))
			return fail(r,
				    r->p < r->end ? "a , was expected" : "the text ends too early");
	}
	r->depth--;
	return true;
}

static bool read_value(struct reader *r, struct json *out)
{
	skip(r);
	if (r->p >= r->end)
		return fail(r, "the text ends too early");
	if (++r->values > 5000000)
		return fail(r, "too many values for one file");
	switch (*r->p) {
	case '"':
		out->kind = WORDS;
		return read_words(r, &out->words);
	case '[':
		out->kind = LIST;
		return read_members(r, out);
	case '{':
		out->kind = OBJECT;
		return read_members(r, out);
	case '-':
	case '0':
	case '1':
	case '2':
	case '3':
	case '4':
	case '5':
	case '6':
	case '7':
	case '8':
	case '9':
		return read_number(r, out);
	default:
		return read_name(r, out);
	}
}

struct json *read_json(struct pool *pool, struct bytes from, const char **why)
{
	struct reader r = { pool, from.p, from.p + from.n, NULL, 0, 0 };
	struct json *out = take(pool, sizeof(*out));
	bool good = read_value(&r, out);

	skip(&r);
	if (good && r.p != r.end)
		good = fail(&r, "something stands behind the end");
	if (!good && why)
		*why = words(pool, "%s (byte %zu)", r.why, (size_t)(r.p - from.p));
	return good ? out : NULL;
}

struct json *at(const struct json *object, const char *name)
{
	size_t n = strlen(name);

	if (object && object->kind == OBJECT)
		for (size_t i = 0; i < object->n; i++)
			if (object->names[i].n == n && !memcmp(object->names[i].p, name, n))
				return &object->in[i];
	return NULL;
}

const char *words_at(const struct json *object, const char *name)
{
	struct json *one = at(object, name);

	return one && one->kind == WORDS ? one->words.p : NULL;
}

void write_words(FILE *to, const char *from)
{
	if (!from) {
		fputs("null", to);
		return;
	}
	fputc('"', to);
	while (*from) {
		unsigned c;
		size_t n = letter(from, &c);

		from += n ? n : 1; /* what a server sends need not be UTF-8 */
		if (c == '"' || c == '\\')
			fprintf(to, "\\%c", (int)c);
		else if (c > 0xffff)
			fprintf(to, "\\u%04x\\u%04x", 0xd800 + ((c - 0x10000) >> 10),
				0xdc00 + ((c - 0x10000) & 0x3ff));
		else if (c < 32 || c > 126)
			fprintf(to, "\\u%04x", c);
		else
			fputc((int)c, to);
	}
	fputc('"', to);
}
