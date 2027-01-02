/* Mosquitto (MQTT) */
#include "ask.h"

#include <openssl/rand.h>

void ask_mosquitto(struct maker *m)
{
	static const char signs[] = "0123456789abcdef";
	unsigned char random[4] = { 0 };
	char name[8];
	struct bytes connect;

	RAND_bytes(random, sizeof(random)); /* a used name would throw out its owner */
	for (int i = 0; i < 8; i++)
		name[i] = signs[random[i / 2] >> (i % 2 ? 0 : 4) & 15];
	connect = JOIN(m->pool, BYTES("\x10\x14\0\4MQTT\4\2\0\x3c\0\x08"),
		       ((struct bytes){ name, 8 }));
	question(m, "version");
	step(m, SEND, connect);
	say(m, "\x82\x18\0\1\0\x13$SYS/broker/version\0");
	question(m, "uptime");
	step(m, SEND, connect);
	say(m, "\x82\x17\0\1\0\x12$SYS/broker/uptime\0");
	question(m, "first");
	say(m, "\xc0");
}
