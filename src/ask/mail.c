/* Mail, and FTP, which talks in the same way */
#include "ask.h"

static void imap(struct maker *m, bool tls)
{
	struct text deep = { .pool = m->pool };

	put_words(&deep, "e NOOP ");
	for (int i = 0; i < 300; i++)
		put(&deep, "(", 1);
	put_words(&deep, "\r\n");
	question(m, "capability");
	if (tls)
		step(m, TLS, NO_BYTES);
	wait_first(m);
	say(m, "a CAPABILITY\r\n");
	say(m, "b ID NIL\r\n");
	say(m, "d NOOP ((a))\r\n");
	step(m, SEND, done(&deep));
	say(m, "c LOGOUT\r\n");
}

static void pop(struct maker *m, bool tls)
{
	question(m, "capa");
	if (tls)
		step(m, TLS, NO_BYTES);
	wait_first(m);
	say(m, "CAPA\r\n");
	say(m, "QUIT\r\n");
}

void ask_ftp(struct maker *m)
{
	question(m, "banner");
	wait_first(m);
	say(m, "SYST\r\n");
	say(m, "FEAT\r\n");
	say(m, "HELP\r\n");
	say(m, "QUIT\r\n");
}

void ask_mail(struct maker *m)
{
	question(m, "ehlo");
	wait_first(m);
	say(m, "EHLO lab.test\r\n");
	say(m, "HELP\r\n");
	say(m, "QUIT\r\n");
	question(m, "literal");
	wait_first(m);
	say(m, "EHLO [300.1.1.1]\r\n");
	say(m, "EHLO [010.1.1.1]\r\n");
	say(m, "QUIT\r\n");
	question(m, "chunk");
	wait_first(m);
	say(m, "EHLO lab.test\r\n");
	say(m, "BDAT 0 LAST\r\n");
	say(m, "BDAT 20000000 LAST\r\n");
	ask_library(m, true);
}

void ask_ftp_21(struct maker *m)
{
	ask_ftp(m);
	question(m, "quoted");
	wait_first(m);
	say(m, "NOOP\r\n");
	say(m, "\"NOOP\"\r\n");
	say(m, "QUIT\r\n");
}

void ask_mail_tls(struct maker *m)
{
	question(m, "ehlo");
	step(m, TLS, NO_BYTES);
	wait_first(m);
	say(m, "EHLO lab.test\r\n");
	say(m, "HELP\r\n");
	say(m, "QUIT\r\n");
	ask_library(m, false);
}

void ask_pop(struct maker *m)
{
	pop(m, false);
}

void ask_pop_tls(struct maker *m)
{
	pop(m, true);
}

void ask_imap(struct maker *m)
{
	imap(m, false);
}

void ask_imap_tls(struct maker *m)
{
	imap(m, true);
}
