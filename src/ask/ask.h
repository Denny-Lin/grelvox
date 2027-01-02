/* What the files share that make the questions */
#ifndef ASK_H
#define ASK_H

#include "../grelvox.h"

struct maker {
	struct pool *pool;
	const char *ip;
	struct questions out;
};

/* ---- question.c: puts questions together ---- */

#define NO_BYTES ((struct bytes){ 0 })
#define say(m, literal) step(m, SEND, BYTES(literal))
#define JOIN(pool, ...)                                                            \
	join(pool, sizeof((struct bytes[]){ __VA_ARGS__ }) / sizeof(struct bytes), \
	     (struct bytes[]){ __VA_ARGS__ })
#define DER(pool, tag, ...) der(pool, tag, JOIN(pool, __VA_ARGS__))

void question(struct maker *m, const char *name);
void step(struct maker *m, enum step_kind kind, struct bytes data);
void wait_first(struct maker *m);
void build(struct maker *m,
	   struct bytes (*make)(struct pool *, const char *, const struct bytes *, size_t));
void zeros(struct text *t, size_t n);
struct bytes der(struct pool *pool, int tag, struct bytes body);
struct bytes join(struct pool *pool, size_t n, const struct bytes *parts);
struct bytes with_size(struct pool *pool, int size, struct bytes body);

/* ---- one file for each kind of service ---- */

void ask_pages(struct maker *m, int port);
void ask_web(struct maker *m);
void ask_web_80(struct maker *m);
void ask_web_tls(struct maker *m);
void ask_varnish(struct maker *m);
void ask_squid(struct maker *m);
void ask_library(struct maker *m, bool mail);
void ask_dns(struct maker *m);
void ask_dns_5301(struct maker *m);
void ask_dns_version(struct maker *m);
void ask_dns_tls(struct maker *m);
void ask_dns_udp(struct maker *m);
void ask_smb(struct maker *m);
void ask_desktop(struct maker *m);
void ask_winrm(struct maker *m);
void ask_rsync(struct maker *m);
void ask_ftp(struct maker *m);
void ask_ftp_21(struct maker *m);
void ask_mail(struct maker *m);
void ask_mail_tls(struct maker *m);
void ask_pop(struct maker *m);
void ask_pop_tls(struct maker *m);
void ask_imap(struct maker *m);
void ask_imap_tls(struct maker *m);
void ask_ldap(struct maker *m);
void ask_ldap_tls(struct maker *m);
void ask_kerberos(struct maker *m);
void ask_snmp(struct maker *m);
void ask_nrpe(struct maker *m);
void ask_mosquitto(struct maker *m);

#endif
