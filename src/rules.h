/* The tables in rules.c */
#ifndef RULES_H
#define RULES_H

#include "grelvox.h"

#define FRONT "Via|Age|X-Varnish|X-Cache(?:-[\\w-]+)?|X-Proxy-Cache|CF-Cache-Status|X-Served-By" /* what a server in front adds */
#define CACHE "(?i)\\n(?:" FRONT "):"
/* Tomcat sends none of these, so another server stands before it. Some send nothing either: see direct() */
#define PASSED "(?i)\\n(?:Server|" FRONT "):"
/* A page that no other server brought */
#define OWN "(?i)\\A\\nHTTP/1\\.[01] 200 (?=\\r)(?:(?!\\n(?:[S]erver|" FRONT "):|\\r\\n\\r\\n).)*\\r\\n\\r\\n"
#define NTLM "NTLMSSP\\0\\x02.{39}\\x06\\x01\\0{5}\\x0f"
/* Names of systems that the data does not cover. A version alone never tells the system. */
#define OTHERS "Rocky|Red ?Hat|AlmaLinux|CentOS|Fedora|S[uU]SE|Alpine|-RH\\b|\\.el\\d|Amazon|Oracle Linux|Gentoo|Raspbian|Arch Linux|(?:Free|Open|Net)BSD|\\((?:Unix|Win\\d\\d|Darwin)\\)"
#define MUMBLE "\\0([\\x01-\\x09])([\\0-\\x63])(.)lab12345" /* 1.5.517 does not fit into one byte: it says 1.5.255 */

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

struct border {
	const char *last, *first;
};

enum { ALL_ANSWERS = -1, HUNG_UP = -2 };

struct mark {
	const char *source, *question;
	int number; /* of the answer */
	const char *whole, *old, *new;
	struct border where[SYSTEMS];
	bool sure;
};

struct library {
	const char *source, *question, *users, *ready, *old, *new;
	struct border where[SYSTEMS];
};

extern const struct rule rules[];
extern const struct hint hints[];
extern const struct page pages[];
extern const struct mark marks[];
extern const struct library libraries[];
extern const size_t n_rules, n_hints, n_pages, n_marks, n_libraries;
extern const char *const own_name[SYSTEMS];

#endif
