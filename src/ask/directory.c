/* Directories and logins: LDAP and Kerberos. Nobody logs in */
#include "ask.h"

static struct bytes ldap(struct pool *pool, const char *base, struct bytes attributes)
{
	struct bytes zero = BYTES("\0");

	return DER(pool, 0x30, der(pool, 2, BYTES("\1")),
		   DER(pool, 0x63, der(pool, 4, bytes(base)), der(pool, 10, zero),
		       der(pool, 10, zero), der(pool, 2, zero), der(pool, 2, zero),
		       der(pool, 1, zero), der(pool, 0x87, BYTES("objectClass")),
		       der(pool, 0x30, attributes)));
}

static struct bytes root_entry(struct pool *pool)
{
	return ldap(pool, "", JOIN(pool, der(pool, 4, BYTES("*")), der(pool, 4, BYTES("+"))));
}

/* Names in Kerberos: how many parts, and the kind */
static struct bytes principal(struct pool *pool, const char *kind, struct bytes parts)
{
	return DER(pool, 0x30, DER(pool, 0xa0, der(pool, 2, (struct bytes){ (char *)kind, 1 })),
		   DER(pool, 0xa1, der(pool, 0x30, parts)));
}

#define REALM "LAB-NOT-THERE"

/* "error": a ticket for a name that does not exist, in a realm that does not exist. No password
 * goes with it. "service": a ticket for the service of a realm that does not exist, with no name of
 * a user and without the ticket that it needs. MIT says at which step it stopped. */
static struct bytes kerberos(struct pool *pool, bool user)
{
	struct bytes realm = der(pool, 0x1b, BYTES(REALM)),
		     name = JOIN(pool, der(pool, 0x1b, BYTES("krbtgt")), realm),
		     zero = BYTES("\0\0\0\0\0");
	struct bytes who =
		user ? DER(pool, 0xa1,
			   principal(pool, "\1", der(pool, 0x1b, BYTES("lab-not-there")))) :
		       BYTES("");
	struct bytes body = DER(pool, 0x30, DER(pool, 0xa0, der(pool, 3, zero)), who,
				der(pool, 0xa2, realm),
				der(pool, 0xa3, principal(pool, "\2", name)),
				DER(pool, 0xa5, der(pool, 0x18, BYTES("20370101000000Z"))),
				DER(pool, 0xa7, der(pool, 2, BYTES("\1"))),
				DER(pool, 0xa8, DER(pool, 0x30, der(pool, 2, BYTES("\x12")))));

	return with_size(
		pool, 4,
		DER(pool, user ? 0x6a : 0x6c,
		    DER(pool, 0x30, DER(pool, 0xa1, der(pool, 2, BYTES("\5"))),
			DER(pool, 0xa2, der(pool, 2, user ? BYTES("\x0a") : BYTES("\x0c"))),
			der(pool, 0xa4, body))));
}

void ask_ldap(struct maker *m)
{
	question(m, "rootdse");
	step(m, SEND, root_entry(m->pool));
	question(m, "monitor");
	step(m, SEND, ldap(m->pool, "cn=Monitor", der(m->pool, 4, BYTES("monitoredInfo"))));
}

void ask_ldap_tls(struct maker *m)
{
	question(m, "rootdse");
	step(m, TLS, NO_BYTES);
	step(m, SEND, root_entry(m->pool));
}

void ask_kerberos(struct maker *m)
{
	question(m, "service");
	step(m, SEND, kerberos(m->pool, false));
	question(m, "error");
	step(m, SEND, kerberos(m->pool, true));
}
