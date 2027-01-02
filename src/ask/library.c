/* The library behind TLS */
#include "ask.h"

static void extension(struct text *t, int kind, struct bytes body)
{
	put_number(t, (uint64_t)kind, 2, true);
	put_number(t, body.n, 2, true);
	put(t, body.p, body.n);
}

static struct bytes greeting(struct pool *pool, struct bytes ciphers, struct bytes extensions)
{
	struct text body = { .pool = pool }, t = { .pool = pool };
	struct bytes all;

	put(&body, "\3\3", 2);
	for (int i = 0; i < 8; i++)
		put(&body, "lab.", 4);
	put(&body, "\0", 1);
	put_number(&body, ciphers.n, 2, true);
	put(&body, ciphers.p, ciphers.n);
	put(&body, "\1\0", 2);
	put_number(&body, extensions.n, 2, true);
	put(&body, extensions.p, extensions.n);
	all = done(&body);
	put(&t, "\x16\3\1", 3);
	put_number(&t, all.n + 4, 2, true);
	put(&t, "\1", 1);
	put_number(&t, all.n, 3, true);
	put(&t, all.p, all.n);
	return done(&t);
}

/* After the first answer of the server comes a message that is too short. It is refused before
 * anything is decrypted; a fix of OpenSSL changed the way to refuse it. */
void ask_library(struct maker *m, bool mail)
{
	struct text old = { .pool = m->pool }, zero = { .pool = m->pool },
		    key = { .pool = m->pool };

	extension(&old, 10, BYTES("\0\2\0\x17"));
	extension(&old, 11, BYTES("\1\0"));
	extension(&old, 13, BYTES("\0\x0c\4\3\5\3\4\1\5\1\x08\4\x08\5"));
	extension(&old, 0xff01, BYTES("\0"));
	/* A key for TLS 1.3 that is all zeros, which every server has to refuse */
	put_number(&key, 36, 2, true);
	put_number(&key, 29, 2, true);
	put_number(&key, 32, 2, true);
	zeros(&key, 32);
	extension(&zero, 10, BYTES("\0\4\0\x1d\0\x17"));
	extension(&zero, 13, BYTES("\0\x0e\4\3\5\3\4\1\5\1\x08\4\x08\5\x08\7"));
	extension(&zero, 43, BYTES("\2\3\4"));
	extension(&zero, 51, done(&key));
	for (int i = 0; i < 3; i++) {
		question(m, i == 0 ? "library" : i == 1 ? "library zero" : "library plain");
		if (mail) {
			wait_first(m);
			say(m, "EHLO lab.test\r\n");
			say(m, "STARTTLS\r\n");
		}
		if (i == 0) {
			step(m, SEND,
			     greeting(m->pool, BYTES("\xc0\x2f\xc0\x2b\xc0\x30\xc0\x2c"),
				      done(&old)));
			say(m,
			    "\x16\3\3\0\x46\x10\0\0\x42\x41" /* the base point of P-256 */
			    "\x04\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96"
			    "\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5"
			    "\x14\3\3\0\1\1\x16\3\3\0\x10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
		} else if (i == 1) {
			step(m, SEND, greeting(m->pool, BYTES("\x13\1\x13\2\x13\3"), done(&zero)));
		} else { /* a greeting without any TLS */
			say(m, "EHLO lab.test\r\n");
		}
	}
}
