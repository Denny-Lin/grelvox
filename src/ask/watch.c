/* Programs that watch computers: SNMP and NRPE */
#include "ask.h"

static struct bytes snmp(struct pool *pool)
{
	/* description, kind, version of net-snmp, first installed package */
	static const struct bytes names[] = { { (char *)"\x2b\6\1\2\1\1\1\0", 8 },
					      { (char *)"\x2b\6\1\2\1\1\2\0", 8 },
					      { (char *)"\x2b\6\1\4\1\x8f\x65\x64\2\0", 10 },
					      { (char *)"\x2b\6\1\2\1\x19\6\3\1\2\1", 11 } };
	struct bytes zero = BYTES("\0"), all = BYTES("");

	for (int i = 0; i < 4; i++)
		all = JOIN(pool, all,
			   DER(pool, 0x30, der(pool, 6, names[i]), der(pool, 5, BYTES(""))));
	return DER(pool, 0x30, der(pool, 2, BYTES("\1")), der(pool, 4, BYTES("public")),
		   DER(pool, 0xa0, der(pool, 2, BYTES("\1")), der(pool, 2, zero),
		       der(pool, 2, zero), der(pool, 0x30, all)));
}

/* Version 3 begins with this question, which has no name and no password: what is the number of
 * this server? In it net-snmp names itself. */
static struct bytes engine(struct pool *pool)
{
	struct bytes none = BYTES(""), zero = BYTES("\0");
	struct bytes sender = DER(pool, 0x30, der(pool, 4, none), der(pool, 2, zero),
				  der(pool, 2, zero), der(pool, 4, none), der(pool, 4, none),
				  der(pool, 4, none));

	return DER(pool, 0x30, der(pool, 2, BYTES("\3")),
		   DER(pool, 0x30, der(pool, 2, BYTES("\1")), der(pool, 2, BYTES("\0\xff\xe3")),
		       der(pool, 4, BYTES("\4")), der(pool, 2, BYTES("\3"))),
		   der(pool, 4, sender),
		   DER(pool, 0x30, der(pool, 4, none), der(pool, 4, none),
		       DER(pool, 0xa0, der(pool, 2, BYTES("\1")), der(pool, 2, zero),
			   der(pool, 2, zero), der(pool, 0x30, none))));
}

void ask_snmp(struct maker *m)
{
	question(m, "engine");
	step(m, SEND, engine(m->pool));
	question(m, "sysdescr");
	step(m, SEND, snmp(m->pool));
}

/* Asks for the version, which NRPE tells every address that may ask */
static struct bytes nrpe(struct pool *pool)
{
	/* 10 bytes of head, 1024 of text and 2 more */
	char body[1036] = "\0\2\0\1\0\0\0\0\0\0_NRPE_CHECK";
	uint32_t crc = 0xffffffff;

	for (size_t i = 0; i < sizeof(body); i++) {
		crc ^= (unsigned char)body[i];
		for (int k = 0; k < 8; k++)
			crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
	}
	crc = ~crc;
	for (int i = 0; i < 4; i++)
		body[4 + i] = (char)(crc >> (24 - 8 * i));
	return copy(pool, body, sizeof(body));
}

void ask_nrpe(struct maker *m)
{
	question(m, "version");
	step(m, ANONYMOUS_TLS, NO_BYTES);
	step(m, SEND, nrpe(m->pool));
}
