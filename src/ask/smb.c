/* Windows and Samba */
#include "ask.h"

#include <string.h>

/* Asks for the challenge only */
#define NTLM_BYTES \
	"NTLMSSP\0\1\0\0\0\x97\x82\x08\xe2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x0a\0\x61\x4a\0\0\0\x0f"
/* A session without a name and a password */
#define NOBODY \
	"NTLMSSP\0\3\0\0\0\1\0\1\0\x40\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\0\0\0\0\x41\0\0\0\x05\x8a\x08\x20\0"

static struct bytes smb(struct pool *pool, int command, int number, struct bytes body,
			uint64_t session, uint64_t tree)
{
	struct text t = { .pool = pool };

	put(&t, "\xfeSMB\x40\0\1\0\0\0\0\0", 12);
	put_number(&t, (uint64_t)command, 2, false);
	put(&t, "\1\0\0\0\0\0\0\0\0\0", 10);
	put_number(&t, (uint64_t)number, 8, false);
	put_number(&t, 0, 4, false);
	put_number(&t, tree, 4, false);
	put_number(&t, session, 8, false);
	zeros(&t, 16);
	put(&t, body.p, body.n);
	return with_size(pool, 4, done(&t));
}

static struct bytes session_setup(struct pool *pool, struct bytes token)
{
	struct text t = { .pool = pool };

	put(&t, "\x19\0\0\1\0\0\0\0\0\0\0\0\x58\0", 14);
	put_number(&t, token.n, 2, false);
	zeros(&t, 8);
	put(&t, token.p, token.n);
	return done(&t);
}

static void smb_start(struct maker *m)
{
	static const char body[] =
		"\x24\0\2\0\1\0\0\0\0\0\0\0\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\0\0\0\0\0\0\0\0\2\2\x10\2";

	step(m, SEND, smb(m->pool, 0, 0, (struct bytes){ (char *)body, sizeof(body) - 1 }, 0, 0));
	step(m, SEND, smb(m->pool, 1, 1, session_setup(m->pool, BYTES(NTLM_BYTES)), 0, 0));
}

/* One question of SMB 3.1.1 that offers two ways to sign: GMAC and CMAC */
static void signing(struct maker *m)
{
	struct text t = { .pool = m->pool };

	put(&t, "\x24\0\1\0\1\0\0\0\0\0\0\0", 12);
	for (int i = 0; i < 16; i++)
		put(&t, "\x11", 1);
	put(&t, "\x68\0\0\0\2\0\0\0\x11\3\0\0\1\0\x26\0\0\0\0\0\1\0\x20\0\1\0", 26);
	zeros(&t, 34);
	put(&t, "\x08\0\6\0\0\0\0\0\2\0\2\0\1\0", 14);
	question(m, "signing");
	step(m, SEND, smb(m->pool, 0, 0, done(&t), 0, 0));
}

static uint64_t number_at(struct bytes from, size_t place, int size)
{
	uint64_t out = 0;

	for (int i = size - 1; i >= 0; i--)
		out = out << 8 | (unsigned char)from.p[place + (size_t)i];
	return out;
}

/* The numbers of the session and of the share. Later answers can carry another number in the place
 * of the share. */
static void smb_numbers(const struct bytes *got, size_t n, uint64_t *session, uint64_t *tree)
{
	*session = *tree = 0;
	for (size_t i = 0; i < n; i++)
		if (got[i].n >= 68 && !memcmp(got[i].p + 4, "\xfeSMB", 4)) {
			uint64_t now_session = number_at(got[i], 44, 8);

			*session = now_session ? now_session : *session;
			if (number_at(got[i], 16, 2) == 3)
				*tree = number_at(got[i], 40, 4);
		}
}

static void put_wide(struct text *t, const char *from)
{
	for (; *from; from++) {
		put(t, from, 1);
		put(t, "", 1);
	}
}

/* Samba tells everybody the text that describes it. By default that is "Samba" and its version. The
 * steps are those of a computer that lists the shares: a session without a name and a password,
 * then one question. */
static struct bytes as_nobody(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	uint64_t session, tree;

	(void)ip;
	smb_numbers(got, n, &session, &tree);
	return smb(pool, 1, 2, session_setup(pool, BYTES(NOBODY)), session, 0);
}

static struct bytes share(struct pool *pool, const char *ip, const struct bytes *got, size_t n)
{
	struct text t = { .pool = pool }, path = { .pool = pool };
	struct bytes all;
	uint64_t session, tree;

	smb_numbers(got, n, &session, &tree);
	put_wide(&path, words(pool, "\\\\%s\\IPC$", ip));
	all = done(&path);
	put(&t, "\x09\0\0\0\x48\0", 6);
	put_number(&t, all.n, 2, false);
	put(&t, all.p, all.n);
	return smb(pool, 3, 3, done(&t), session, 0);
}

static struct bytes open_service(struct pool *pool, const char *ip, const struct bytes *got,
				 size_t n)
{
	struct text t = { .pool = pool };
	uint64_t session, tree;

	(void)ip;
	smb_numbers(got, n, &session, &tree);
	put(&t, "\x39\0\0\0\2\0\0\0", 8);
	zeros(&t, 16);
	put_number(&t, 0x12019f, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 7, 4, false);
	put_number(&t, 1, 4, false);
	put_number(&t, 0, 4, false);
	put(&t, "\x78\0\x0c\0\0\0\0\0\0\0\0\0", 12);
	put_wide(&t, "srvsvc");
	return smb(pool, 5, 4, done(&t), session, tree);
}

static struct bytes rpc(struct pool *pool, int kind, int number, struct bytes body)
{
	struct text t = { .pool = pool };

	put(&t, "\5\0", 2);
	put_number(&t, (uint64_t)kind, 1, false);
	put(&t, "\3\x10\0\0\0", 5);
	put_number(&t, body.n + 16, 2, false);
	put_number(&t, 0, 2, false);
	put_number(&t, (uint64_t)number, 4, false);
	put(&t, body.p, body.n);
	return done(&t);
}

static struct bytes through_pipe(struct pool *pool, int number, const struct bytes *got, size_t n,
				 struct bytes data)
{
	struct text t = { .pool = pool };
	uint64_t session, tree;
	char file[16] = { 0 };

	for (size_t i = 0; i < n; i++)
		if (got[i].n >= 18 && number_at(got[i], 16, 2) == 5) {
			if (got[i].n > 132)
				memcpy(file, got[i].p + 132,
				       got[i].n - 132 < 16 ? got[i].n - 132 : 16);
			break;
		}
	smb_numbers(got, n, &session, &tree);
	put(&t, "\x39\0\0\0\x17\xc0\x11\0", 8);
	put(&t, file, 16);
	put_number(&t, 120, 4, false);
	put_number(&t, data.n, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 120, 4, false);
	put_number(&t, 0, 4, false);
	put_number(&t, 4096, 4, false);
	put_number(&t, 1, 4, false);
	put_number(&t, 0, 4, false);
	put(&t, data.p, data.n);
	return smb(pool, 11, number, done(&t), session, tree);
}

static struct bytes bind_service(struct pool *pool, const char *ip, const struct bytes *got,
				 size_t n)
{
	(void)ip;
	return through_pipe(
		pool, 5, got, n,
		rpc(pool, 11, 1,
		    BYTES("\xb8\x10\xb8\x10\0\0\0\0\1\0\0\0\0\0\1\0"
			  "\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88\3\0\0\0\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\0\x2b\x10\x48\x60\2\0\0\0")));
}

static struct bytes server_info(struct pool *pool, const char *ip, const struct bytes *got,
				size_t n)
{
	struct text stub = { .pool = pool }, name = { .pool = pool }, t = { .pool = pool };
	struct bytes all;

	put_wide(&name, words(pool, "\\\\%s", ip));
	zeros(&name, 2);
	all = done(&name);
	put_number(&stub, 0x20000, 4, false);
	put_number(&stub, all.n / 2, 4, false);
	put_number(&stub, 0, 4, false);
	put_number(&stub, all.n / 2, 4, false);
	put(&stub, all.p, all.n);
	zeros(&stub, (4 - all.n % 4) % 4);
	put_number(&stub, 101, 4, false);
	all = done(&stub);
	put_number(&t, all.n, 4, false);
	put(&t, "\0\0\x15\0", 4);
	put(&t, all.p, all.n);
	return through_pipe(pool, 6, got, n, rpc(pool, 0, 2, done(&t)));
}

void ask_smb(struct maker *m)
{
	question(m, "ntlm");
	smb_start(m);
	signing(m);
	question(m, "comment");
	smb_start(m);
	build(m, as_nobody);
	build(m, share);
	build(m, open_service);
	build(m, bind_service);
	build(m, server_info);
}

/* The desktop of Windows, as xrdp offers it too. It says that it knows TLS and CredSSP. */
void ask_desktop(struct maker *m)
{
	struct pool *pool = m->pool;
	struct bytes token = DER(
		pool, 0xa1,
		DER(pool, 0x30, DER(pool, 0x30, DER(pool, 0xa0, der(pool, 4, BYTES(NTLM_BYTES))))));

	question(m, "ntlm");
	say(m, "\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\3\0\0\0");
	step(m, TLS, NO_BYTES);
	step(m, SEND, DER(pool, 0x30, DER(pool, 0xa0, der(pool, 2, BYTES("\6"))), token));
}

void ask_winrm(struct maker *m)
{
	const char *token = base64(m->pool, BYTES(NTLM_BYTES)).p;

	question(m, "ntlm");
	step(m, SEND,
	     bytes(words(
		     m->pool,
		     "POST /wsman HTTP/1.1\r\nHost: %s\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n",
		     m->ip, token)));
}
