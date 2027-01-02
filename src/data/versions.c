/* Compares versions the way dpkg does, and shortens them to what servers show */
#include "../grelvox.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static int order(char c)
{
	if (c == '~')
		return -1;
	if (!c || isdigit((unsigned char)c))
		return 0;
	return isalpha((unsigned char)c) ? c : (unsigned char)c + 256;
}

/* Texts and numbers in turn. Both parts end at "end". */
static int compare_part(const char *a, const char *a_end, const char *b, const char *b_end)
{
#define A (a < a_end ? *a : 0)
#define B (b < b_end ? *b : 0)
	while (a < a_end || b < b_end) {
		int first = 0;

		while ((A && !isdigit((unsigned char)A)) || (B && !isdigit((unsigned char)B))) {
			if (order(A) != order(B))
				return order(A) < order(B) ? -1 : 1;
			a += a < a_end;
			b += b < b_end;
		}
		while (A == '0')
			a++;
		while (B == '0')
			b++;
		while (isdigit((unsigned char)A) && isdigit((unsigned char)B)) {
			if (!first)
				first = A - B;
			a++;
			b++;
		}
		if (isdigit((unsigned char)A))
			return 1;
		if (isdigit((unsigned char)B))
			return -1;
		if (first)
			return first < 0 ? -1 : 1;
	}
	return 0;
#undef A
#undef B
}

int compare_versions(const char *a, const char *b)
{
	const char *in[2] = { a, b }, *dash[2], *end[2];
	long epoch[2];
	int out;

	for (int i = 0; i < 2; i++) {
		const char *colon = strchr(in[i], ':');

		epoch[i] = colon ? strtol(in[i], NULL, 10) : 0;
		in[i] = colon ? colon + 1 : in[i];
		end[i] = in[i] + strlen(in[i]);
		dash[i] = strrchr(in[i], '-');
	}
	if (epoch[0] != epoch[1])
		return epoch[0] < epoch[1] ? -1 : 1;
	out = compare_part(in[0], dash[0] ? dash[0] : end[0], in[1], dash[1] ? dash[1] : end[1]);
	if (out)
		return out;
	return compare_part(dash[0] ? dash[0] + 1 : "", dash[0] ? end[0] : NULL,
			    dash[1] ? dash[1] + 1 : "", dash[1] ? end[1] : NULL);
}

static const char *bare(const char *version)
{
	const char *colon = strchr(version, ':');

	return colon ? colon + 1 : version;
}

/* 1:2.3.16+dfsg1-3ubuntu2 -> 2.3.16 */
const char *upstream(struct pool *pool, const char *version)
{
	const char *from = bare(version), *dash = strrchr(from, '-');
	size_t n = dash && dash != from ? (size_t)(dash - from) : strlen(from);

	for (size_t i = 0; i < n; i++) {
		if (from[i] == '+' || from[i] == '~') {
			n = i;
		} else if (from[i] == '-') { /* 1.2-3really1.1 */
			size_t k = i + 1;

			while (k < n && isdigit((unsigned char)from[k]))
				k++;
			if (n - k >= 6 && !memcmp(from + k, "really", 6))
				n = i;
		}
	}
	return copy(pool, from, n).p;
}

/* Without the number before the colon and without "+ds", "+dfsg1": servers show the version of the
 * project, not that mark. */
const char *plain(struct pool *pool, const char *version)
{
	struct bytes from = bytes(bare(version));
	struct text out = { .pool = pool };
	struct match match;
	size_t at = 0;

	while (find("[+~.](?:ds|dfsg)[\\d.]*(?=-|$)", from, at, &match)) {
		put(&out, from.p + at, match.from[0] - at);
		at = match.to[0];
	}
	put(&out, from.p + at, from.n - at);
	return done(&out).p;
}
