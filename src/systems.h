/* What the program knows about each release. The files in systems/ say it: see systems/list.h. */
#ifndef SYSTEMS_H
#define SYSTEMS_H

#include "grelvox.h"

/* Each rule that reads from an answer whether a fix is there, in the order of the tables: first
 * marks, then libraries */
enum border_name {
	DOVECOT_NOOP,
	DOVECOT_DEEP,
	BIND_CLASS,
	BIND_ANY,
	BIND_LABELS,
	BIND_CHAIN,
	UNBOUND_PADDING_1_19,
	UNBOUND_PADDING_1_22,
	UNBOUND_CROWD,
	KRB5_FLAVOUR,
	EXIM_LITERAL,
	PROFTPD_QUOTED,
	POSTFIX_CHUNK,
	NGINX_HEADS,
	SQUID_MAIL,
	SQUID_LINE_ENDS,
	SQUID_TRANSFER,
	SQUID_GOPHER,
	TRANSMISSION_FRAME,
	MOSQUITTO_FIRST,
	SAMBA_SIGNING,
	TOMCAT_CHUNKED,
	TOMCAT_SHORT,
	TOMCAT_RANGE,
	RABBITMQ_OVERVIEW,
	RABBITMQ_CONNECTION,
	VARNISH_TWO_HOSTS,
	VARNISH_NO_HOST,
	RSYNC_3_2_8,
	RSYNC_3_5_AFTER_3_2,
	RSYNC_3_5_AFTER_3_4,
	RSYNC_LINE_1213_UBUNTU,
	RSYNC_LINE_1213_DEBIAN,
	RSYNC_LINE_1159,
	RSYNC_LINE_1168,
	RSYNC_LINE_3_4_1,
	OPENSSL_LIBRARY,
	OPENSSL_ZERO,
	OPENSSL_PLAIN,
	BORDERS
};

/* The last package with the old answer, and the first with the new one. Without them the rule tells
 * nothing about the release. */
struct border {
	const char *last, *first;
};

struct system {
	const char *family, *number, *code, *name; /* "Ubuntu", "22.04", "jammy", "Ubuntu 22.04" */
	const char *released, *until; /* 2022-04-21 */
	const char *backport, *ssh_end, *ssh, *mark, *greeting;
	bool own_postfix;
	size_t repairs; /* about so many are known at least */
	struct border borders[BORDERS];
};

extern const struct system systems[SYSTEMS];

#endif
