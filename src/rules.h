/* The tables in rules.c */
#ifndef RULES_H
#define RULES_H

#include "grelvox.h"

#define FRONT "Via|Age|X-Varnish|X-Cache(?:-[\\w-]+)?|X-Proxy-Cache|CF-Cache-Status|X-Served-By" /* what a server in front adds */
#define CACHE "(?i)\\n(?:" FRONT "):"
/* Tomcat sends none of these, so another server stands before it. Some send nothing either: see direct_ports() */
#define PASSED "(?i)\\n(?:Server|" FRONT "):"
/* A page that no other server brought */
#define OWN "(?i)\\A\\nHTTP/1\\.[01] 200 (?=\\r)(?:(?!\\n(?:[S]erver|" FRONT "):|\\r\\n\\r\\n).)*\\r\\n\\r\\n"
#define NTLM "NTLMSSP\\0\\x02.{39}\\x06\\x01\\0{5}\\x0f"
/* Names of systems that the data does not cover. A version alone never tells the system. */
#define OTHERS "Rocky|Red ?Hat|AlmaLinux|CentOS|Fedora|S[uU]SE|Alpine|-RH\\b|\\.el\\d|Amazon|Oracle Linux|Gentoo|Raspbian|Arch Linux|(?:Free|Open|Net)BSD|\\((?:Unix|Win\\d\\d|Darwin)\\)"
#define MUMBLE "\\0([\\x01-\\x09])([\\0-\\x63])(.)lab12345" /* 1.5.517 does not fit into one byte: it says 1.5.255 */

/* What in a version names a release, also one that is not supported */
#define MARK "(?i:(?<![a-z0-9])(?:deb(?:ian)?|bpo)\\d+|(?:[.~+_]|[-~+](?:ubuntu|ubu|u)|bpo|ppa|local)(?:1[4-9]|2\\d)\\.?(?:04|10)(?!\\d)|(?<![a-z])(?:trusty|xenial|bionic|focal|groovy|hirsute|impish|jammy|kinetic|lunar|mantic|noble|oracular|plucky|questing|resolute|stretch|buster|bullseye|bookworm|trixie|forky|sid|kali)(?![a-z])|[._~](?:el|fc)\\d+(?![a-z]))"

struct rule {
	int ports[6];
	const char *pattern, *source;
};

struct hint {
	int ports[6];
	const char *pattern, *source, *least, *below;
};

struct page {
	const char *source, *pattern;
};

/* Each rule that reads from an answer whether a fix is there, in the order of the tables: first marks, then libraries */
enum border_name {
	DOVECOT_NOOP, DOVECOT_DEEP, BIND_CLASS, BIND_ANY, BIND_LABELS, BIND_CHAIN, UNBOUND_PADDING_1_19, UNBOUND_PADDING_1_22, UNBOUND_CROWD, KRB5_FLAVOUR, EXIM_LITERAL,
	PROFTPD_QUOTED, POSTFIX_CHUNK, NGINX_HEADS, SQUID_MAIL, SQUID_LINE_ENDS, SQUID_TRANSFER, SQUID_GOPHER, MOSQUITTO_FIRST, SAMBA_SIGNING, TOMCAT_CHUNKED, TOMCAT_SHORT, TOMCAT_RANGE,
	RABBITMQ_OVERVIEW, RABBITMQ_CONNECTION, VARNISH_TWO_HOSTS, VARNISH_NO_HOST, RSYNC_3_2_8, RSYNC_3_5_AFTER_3_2, RSYNC_3_5_AFTER_3_4, RSYNC_LINE_1213_UBUNTU, RSYNC_LINE_1213_DEBIAN,
	RSYNC_LINE_1159, RSYNC_LINE_1168, RSYNC_LINE_3_4_1, OPENSSL_LIBRARY, OPENSSL_ZERO, OPENSSL_PLAIN,
	BORDERS
};

/* The last package with the old answer, and the first with the new one. Without them the rule tells nothing about the release. */
struct border {
	const char *last, *first;
};

/* What belongs to one release alone: see systems/list.h */
struct system {
	const char *family, *number, *code, *name; /* "Ubuntu", "22.04", "jammy", "Ubuntu 22.04" */
	const char *released, *until; /* 2022-04-21 */
	const char *backport, *ssh_end, *ssh, *mark, *greeting;
	bool own_postfix;
	size_t repairs; /* about so many are known at least */
	struct border borders[BORDERS];
};

enum { ALL_ANSWERS = -1, HUNG_UP = -2 };

struct mark {
	enum border_name border;
	const char *source, *question;
	int number; /* of the answer */
	const char *whole; /* all answers must show this; NULL: anything */
	const char *old, *new; /* the answer before the fix, and with it */
	bool sure; /* nothing else can change the answer */
	/* What is special about one program. Most rules have none of these. */
	const char *cached; /* an answer with this can come out of the memory of a program in front, and tells nothing */
	const char *names_family; /* only sure if an answer at the same port has this, and its group is the name of the family */
	int sure_port; /* only sure at this port: at others a program in front can repair the broken question */
};

struct library {
	enum border_name border;
	const char *source, *question, *users, *ready, *old, *new;
};

extern const struct rule rules[];
extern const struct hint hints[];
extern const struct page pages[];
extern const struct mark marks[];
extern const struct library libraries[];
extern const size_t n_rules, n_hints, n_pages, n_marks, n_libraries;
extern const struct system systems[SYSTEMS];

#endif
