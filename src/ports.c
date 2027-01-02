/* Which ports belong together. This is the only place that knows it. */
#include "grelvox.h"

enum relation {
	SAME_SERVER, /* the same server with TLS: what one of them answers counts for both */
	SAME_SERVICE, /* the same service with TLS */
	SAME_PROGRAM, /* another task of the same program */
};

static const struct {
	int port, main;
	enum relation relation;
} pairs[] = {
	{ 993, 143, SAME_SERVER }, /* IMAP */
	{ 995, 110, SAME_SERVER }, /* POP3 */
	{ 465, 25, SAME_SERVER }, /* SMTP */
	{ 636, 389, SAME_SERVICE }, /* LDAP */
	{ 15672, 5672, SAME_PROGRAM }, /* the web pages of RabbitMQ */
	{ 749, 88, SAME_PROGRAM }, /* the administration of Kerberos */
};

/* The main port for one with this relation, or 0 */
static int main_of(int port, enum relation from, enum relation to)
{
	for (size_t i = 0; i < sizeof(pairs) / sizeof(*pairs); i++)
		if (pairs[i].port == port && pairs[i].relation >= from && pairs[i].relation <= to)
			return pairs[i].main;
	return 0;
}

int same_server(int port)
{
	return main_of(port, SAME_SERVER, SAME_SERVER);
}

int plain_port(int port)
{
	int plain = main_of(port, SAME_SERVER, SAME_SERVICE);

	return plain ? plain : port;
}

int main_port(int port)
{
	int known = main_of(port, SAME_PROGRAM, SAME_PROGRAM);

	return known ? known : port;
}
