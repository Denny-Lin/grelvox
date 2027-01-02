/* What tells a program and its version. Found by asking each package of a release, month by month,
 * the same questions. Dots in the patterns also match line ends. */
#include "rules.h"

/* {0} and {1} are the first two numbers of the version. Without ports: every port with TCP. */
const struct rule rules[] = {
	{ { 22, 2222 }, "SSH-2.0-OpenSSH_([\\w.]+ (?:Ubuntu|Debian)-[\\w.+~]+)", "openssh" },
	{ { 22, 2222 }, "SSH-2.0-OpenSSH_([\\w.]+)", "openssh" },
	{ { 22, 2222 }, "SSH-2.0-dropbear_([\\w.]+)", "dropbear" },
	/* At any other port it speaks first. */
	{ { 0 }, "^\\nSSH-2.0-OpenSSH_([\\w.]+ (?:Ubuntu|Debian)-[\\w.+~]+)", "openssh" },
	{ { 0 }, "^\\nSSH-2.0-OpenSSH_([\\w.]+)", "openssh" },
	{ { 3306 }, "5\\.5\\.5-([\\d.]+-MariaDB-[\\w.+~:]+)", "mariadb" },
	{ { 3306 }, "\\n([\\d.]+-MariaDB-[\\w.+~:]+)", "mariadb" },
	{ { 3306 }, "\\n(\\d+\\.\\d+\\.\\d+(?:-[\\w.+~]+)?)\\0", "mysql-{0}.{1}" },
	{ { 53, 853, 5301, 5302 }, "unbound ([\\d.]+)", "unbound" },
	{ { 53, 5301, 5302 }, "PowerDNS Authoritative Server ([\\d.]+)", "pdns" },
	{ { 53, 5301, 5302 }, "dnsmasq-([\\d.]+)", "dnsmasq" },
	{ { 53, 5303 }, "PowerDNS Recursor ([\\d.]+)", "pdns-recursor" },
	{ { 53, 5304 }, "NSD ([\\d.]+)", "nsd" },
	{ { 53, 5301, 5302 }, "[\\x04-\\x60](9\\.\\d+\\.\\d+[\\w.+~-]*)", "bind9" },
	{ { 0 }, "(?i)X-Powered-By: PHP/([\\w.+~-]+)", "php{0}.{1}" },
	{ { 0 }, "Server: Apache/([\\d.]+)", "apache2" },
	{ { 0 }, "Server: nginx/([\\d.]+)", "nginx" },
	{ { 0 }, "Server: lighttpd/([\\d.]+)", "lighttpd" },
	{ { 0 }, "Apache Tomcat/([\\d.]+)", "tomcat{0}" },
	{ { 0 }, "Server: CUPS/([\\d.]+)", "cups" },
	{ { 0 }, "Server: Icecast ([\\d.]+)", "icecast2" },
	{ { 0 }, "(?i)(?:Server: |Via: [\\d.]+ \\S+ \\()squid/([\\d.]+)", "squid" },
	{ { 0 }, "\\(Varnish/([\\d.]+)\\)", "varnish" },
	{ { 0 }, "HAProxy version ([\\w.+~-]+)", "haproxy" },
	{ { 0 }, "tinyproxy/([\\d.]+)", "tinyproxy" },
	{ { 0 }, "Privoxy[ /]([\\d.]+)", "privoxy" },
	{ { 0 }, "MiniDLNA/([\\d.]+)", "minidlna" },
	{ { 0 }, "X-Influxdb-Version: ([\\d.]+)", "influxdb" },
	{ { 0 }, "\"etcdserver\":\"([\\d.]+)\"", "etcd" },
	{ { 0 },
	  "node_exporter_build_info\\{(?:[^}]{0,300}?,)?revision=\"([\\w.+~-]+)\"",
	  "prometheus-node-exporter" },
	{ { 9090 },
	  "\\r\\n\\r\\n\\{\"version\":\"[^\"]*\",\"revision\":\"([\\w.+~]+-[\\w.+~-]+)\"",
	  "prometheus" },
	{ { 9090 }, "\\r\\n\\r\\n\\{\"version\":\"([\\d.]+)", "prometheus" },
	{ { 161 },
	  "\\x8fed\\x02\\0\\x04.(\\d+\\.\\d+(?:\\.\\d+?)*?)(?:\\.pre\\d)?0.\\x06",
	  "net-snmp" },
	{ { 5666 }, "NRPE v([\\d.]+)", "nagios-nrpe" },
	{ { 783 }, "SpamAssassin ([\\d.]+)", "spamassassin" },
	{ { 3551 }, "VERSION  : ([\\d.]+)", "apcupsd" },
	{ { 0 },
	  "node_exporter_build_info\\{(?:[^}]{0,300}?,)?version=\"([\\w.+~-]+)\"",
	  "prometheus-node-exporter" },
	{ { 0 }, "Transmission ([\\d.]+)", "transmission" },
	{ { 21, 2121 }, "\\(vsFTPd ([\\d.]+)\\)", "vsftpd" },
	{ { 21, 2121 }, "ProFTPD ([\\d.]+\\w*)", "proftpd-dfsg" },
	{ { 25 }, "ESMTP Exim ([\\d.]+)", "exim4" },
	{ { 25 }, "Postfix ([\\d.]+)", "postfix" },
	{ { 110, 143 },
	  "Cyrus (?:IMAP|POP3)[^\\r\\n]{1,60}-(?:Debian|Ubuntu)-(\\d[\\w.+~-]*) server ready",
	  "cyrus-imapd" },
	{ { 119 }, "INN ([\\d.]+)", "inn2" },
	{ { 389 }, "OpenLDAP ([\\d.]+)", "openldap" },
	{ { 873 }, "@RSYNCD: ([\\d.]+)", "?rsync protocol" },
	{ { 1883 }, "mosquitto version ([\\d.]+)", "mosquitto" },
	{ { 2181 },
	  "[Zz]ookeeper.version[:=] ?([\\w.+~-]*?\\w)-(?:-1|\\$\\{|[0-9a-f]{20})",
	  "zookeeper" },
	/* Only the old ZooKeeper of Ubuntu 22.04 tells everybody which Java it has. */
	{ { 2181 }, "\\njava\\.version=(11\\.[\\d.]+)\\njava\\.vendor=Ubuntu\\n", "openjdk-lts" },
	{ { 3493 }, "upsd ([\\d.]+)", "nut" },
	{ { 3310 }, "ClamAV ([\\d.]+)", "clamav" },
	{ { 4222 }, "\"version\":\"([\\d.]+)\"", "nats-server" },
	{ { 4730 }, "OK ([\\d.]+)", "gearmand" },
	{ { 4949 }, "version: ([\\d.]+)", "munin" },
	{ { 5672 }, "RabbitMQ.{0,60}?version\\w?[^\\d]{1,8}([\\d.]+)", "rabbitmq-server" },
	{ { 5672 }, "version[^\\d]{1,8}([\\d.]+)", "rabbitmq-server" },
	{ { 5060, 5070 }, "Asterisk PBX ([\\w.+~-]+)", "asterisk" },
	{ { 5060, 5070 }, "kamailio \\(([\\d.]+)", "kamailio" },
	/* Valkey first names the version of Redis that it replaces. */
	{ { 6379 }, "redis_version:([\\d.]+)(?![\\d.]|\\r\\nserver_name:valkey)", "redis" },
	{ { 6379 }, "valkey_version:([\\d.]+)", "valkey" },
	{ { 6600 }, "OK MPD ([\\d.]+)", "?mpd protocol" },
	{ { 6667 }, "ngircd-([\\d.]+)", "ngircd" },
	{ { 10050 }, "\\0(\\d+\\.\\d+\\.\\d+)$", "zabbix" },
	{ { 11211 }, "VERSION ([\\d.]+)", "memcached" },
	{ { 11300 }, "version: \\\"?([\\d.]+)", "beanstalkd" },
	{ { 123 }, "version=\"ntpd ntpsec-([\\d.]+)", "ntpsec" },
	{ { 3478 }, "Coturn-([\\d.]+)", "coturn" },
	{ { 3050 }, "Firebird ([\\d.]+)", "firebird{0}.{1}" },
	{ { 9102 }, "Bacula ([\\d.]+)", "bacula" },
};
const size_t n_rules = sizeof(rules) / sizeof(*rules);

/* Programs that show what they are and not their version. The versions are limits for the version
 * of the project: at least the first, below the second. */
const struct hint hints[] = {
	{ { 445 }, NTLM ".*\\x04\\0\\x02\\0\\0\\0\\x03\\0", "samba", NULL, "4.15.13" },
	{ { 445 }, NTLM ".*\\x04\\0\\0\\0\\x03\\0", "samba", "4.15.6", NULL },
	{ { 445 }, NTLM, "samba", NULL, NULL },
	{ { 110, 143 }, "Dovecot", "dovecot", NULL, NULL },
	{ { 25 }, "ESMTP Postfix.{0,2000}\\n502 5\\.5\\.2", "postfix", NULL, "3.7" },
	{ { 25 }, "ESMTP Postfix.{0,2000}\\n500 5\\.5\\.2", "postfix", "3.7", "3.9" },
	{ { 25 }, "ESMTP Postfix", "postfix", NULL, NULL },
	{ { 21, 2121 }, "ProFTPD.{0,2000} CSID\\r", "proftpd-dfsg", "1.3.8", NULL },
	{ { 21, 2121 }, "ProFTPD.{0,2000}211 End", "proftpd-dfsg", NULL, "1.3.8" },
	{ { 21, 2121 }, "ProFTPD", "proftpd-dfsg", NULL, NULL },
	{ { 21, 2121 }, "Pure-FTPd", "pure-ftpd", NULL, NULL },
	{ { 873 }, "@RSYNCD: 33", "rsync", "3.5", NULL },
	{ { 873 }, "@RSYNCD: 32", "rsync", "3.2.7", NULL },
	{ { 873 }, "@RSYNCD: 31\\.0 \\w", "rsync", "3.2.7", "3.4" },
	{ { 873 }, "@RSYNCD: 31\\.0\\s", "rsync", NULL, "3.2.7" },
	/* The owner can switch the question off since 1.5, and the packages of Ubuntu do. */
	{ { 3310 }, "^\\nCOMMAND UNAVAILABLE\\0", "clamav", "1.5", NULL },
	{ { 3389 },
	  "\\x03\\0\\0\\x13\\x0e\\xd0\\0\\0\\x124\\0\\x02\\x01\\x08\\0\\0\\0\\0\\0",
	  "xrdp",
	  NULL,
	  "0.10" },
	/* This one takes TLS and then ends the conversation in the way of 0.10. */
	{ { 3389 },
	  "\\x03\\0\\0\\x13\\x0e\\xd0\\0\\0\\x124\\0\\x02\\x01\\x08\\0\\x01\\0\\0\\0.*\\x03\\0\\0\\x09\\x02\\xf0\\x80\\x21\\x80",
	  "xrdp",
	  "0.10",
	  NULL },
	/* Only this telnetd begins with the two offers to log in and to encrypt. */
	{ { 23 },
	  "\\xff\\xfb%\\xff\\xfb&\\xff\\xfd\\x18\\xff\\xfd \\xff\\xfd#\\xff\\xfd'\\xff\\xfd\\$",
	  "inetutils",
	  NULL,
	  NULL },
	/* the number of the server begins with the one of the project: 8072 */
	{ { 161 },
	  "\\x02\\x01\\x03.{0,40}\\x04[\\x09-\\x20]\\x80\\0\\x1f\\x88",
	  "net-snmp",
	  NULL,
	  NULL },
	{ { 389 }, "OpenLDAProotDSE", "openldap", NULL, NULL },
	{ { 53, 5301, 5302 },
	  "authors\\x04bind.{0,4000}(?:Evan Hunt|\\nhostmaster\\xc0)",
	  "bind9",
	  NULL,
	  NULL },
	{ { 0 }, "Server: nginx\\r", "nginx", NULL, NULL },
	{ { 0 }, "Server: Apache\\r", "apache2", NULL, NULL },
	{ { 0 }, "Server: Transmission\\r", "transmission", NULL, NULL },
	{ { 0 },
	  OWN ".*<title>Apache Tomcat</title>.*<code>/etc/tomcat11/tomcat-users\\.xml</code>",
	  "tomcat11",
	  NULL,
	  NULL },
	{ { 0 },
	  OWN ".*<title>Apache Tomcat</title>.*<code>/etc/tomcat10/tomcat-users\\.xml</code>",
	  "tomcat10",
	  NULL,
	  NULL },
	{ { 0 },
	  OWN ".*<title>Apache Tomcat</title>.*<code>/etc/tomcat9/tomcat-users\\.xml</code>",
	  "tomcat9",
	  NULL,
	  NULL },
	{ { 5222 }, "This server does not serve ", "prosody", NULL, NULL },
	{ { 0 }, "(?i)<title>[^<]*Privoxy|Privoxy@", "privoxy", NULL, NULL },
	{ { 88 }, "CLIENT_NOT_FOUND|PROCESS_TGS", "krb5", NULL, NULL },
	{ { 3690 }, "\\( success \\( 2 2 ", "subversion", NULL, NULL },
	{ { 9418 }, "ERR access denied or repository not exported", "git", NULL, NULL },
	{ { 5432 }, "Fpostmaster\\.c|Fbackend_startup\\.c", "postgresql", NULL, NULL },
	{ { 0 }, "(?i)<title>Cockpit</title>|[\\\"'/]cockpit/static/", "cockpit", NULL, NULL },
	{ { 6600 }, "OK MPD", "mpd", NULL, NULL },
	{ { 6432 }, "Mbad packet header", "pgbouncer", NULL, NULL },
};
const size_t n_hints = sizeof(hints) / sizeof(*hints);

/* A page can quote anything, so only the head of a web answer counts, except in these pages that
 * the programs make themselves. */
const struct page pages[] = {
	{ "haproxy",
	  "\\r\\n\\r\\n(?:[0-9a-fA-F]+\\r\\n)?<!DOCTYPE[^>]{0,200}>\\s*<html[^>]{0,40}><head><title>Statistics Report for HAProxy(?: on [^<]{1,80})?</title>" },
	{ "tomcat{0}",
	  "<h3>Apache Tomcat/[\\d.]{1,40}(?![\\d.])[^<]{0,200}</h3></body></html>\\s*$" },
	{ "etcd", "\\r\\n\\r\\n\\{\"etcdserver\":" },
	{ "prometheus-node-exporter",
	  "\\A\\nHTTP/(?=(?:(?!\\r\\n\\r\\n).)*\\n(?i:Content-Type): text/plain)(?:(?!\\r\\n\\r\\n).)*\\r\\n\\r\\n(?:[0-9a-fA-F]+\\r\\n)?# HELP " },
};
const size_t n_pages = sizeof(pages) / sizeof(*pages);

/* Dovecot from elsewhere greets in another way. The package of Debian 13 does not name the family,
 * so there the rule is never sure. A container of another release of the same family looks the
 * same. */
#define DOVECOT_GREETING "Dovecot \\((\\w+)\\)"

/* A fix can change an answer: the whole must show this, then the answer before the fix and after
 * it. Which packages these are stands in the file of each release, as the BORDER with this name.
 * "sure": nothing else can change the answer, no setting and no program between that swallows
 * something; else it only helps to judge by the time. */
const struct mark marks[] = {
	{
		.border = DOVECOT_NOOP,
		.source = "dovecot",
		.question = "capability",
		.number = ALL_ANSWERS,
		.old = "\\nd OK",
		.new = "\\nd BAD",
		.sure = true,
		.names_family = DOVECOT_GREETING,
	},
	{
		.border = DOVECOT_DEEP,
		.source = "dovecot",
		.question = "capability",
		.number = ALL_ANSWERS,
		.old = "\\ne BAD Missing",
		.new = "\\ne BAD Too many",
		.sure = true,
		.names_family = DOVECOT_GREETING,
	},
	{
		.border = BIND_CLASS,
		.source = "bind9",
		.question = "class",
		.number = 0,
		.old = "^..\\x124.[\\x05\\x15\\x85\\x95]",
		.new = "^..\\x124.[\\x01\\x11\\x81\\x91]",
		.sure = true,
	},
	/* Only the fixed one leaves the addresses of the name servers out. A setting can do that
	   too, so that tells nothing. */
	{
		.border = BIND_ANY,
		.source = "bind9",
		.question = "any",
		.number = 0,
		.old = "^..\\x124[\\x84-\\x87][\\x00\\x10\\x20\\x80\\x90\\xa0]\\x00\\x01\\x00[\\x01-\\x09]\\x00.\\x00[\\x01-\\x09]\\x09localhost\\x00\\x00\\xff",
		.new = "(?!)",
		.sure = true,
	},
	{
		.border = BIND_LABELS,
		.source = "bind9",
		.question = "labels",
		.number = 1,
		.whole =
			"^\\n..\\x124.[\\x00\\x05\\x10\\x15\\x20\\x25\\x80\\x85\\x90\\x95\\xa0\\xa5]",
		.old = "^..\\x124.[\\x00\\x05\\x10\\x15\\x20\\x25\\x80\\x85\\x90\\x95\\xa0\\xa5]",
		.new = "^..\\x124.[\\x01\\x11\\x81\\x91]",
		.sure = true,
	},
	{
		.border = BIND_CHAIN,
		.source = "bind9",
		.question = "chain",
		.number = 1,
		.whole =
			"^\\n..\\x124.[\\x00\\x05\\x10\\x15\\x20\\x25\\x80\\x85\\x90\\x95\\xa0\\xa5]",
		.old = "^..\\x124.[\\x00\\x05\\x10\\x15\\x20\\x25\\x80\\x85\\x90\\x95\\xa0\\xa5]",
		.new = "^..\\x124.[\\x01\\x11\\x81\\x91]",
		.sure = true,
	},
	/* All answers come together: the version, one without the wish, and two with it. */
	{
		.border = UNBOUND_PADDING_1_19,
		.source = "unbound",
		.question = "padding",
		.number = 1,
		.old = "^\\x00.\\x124.{0,60}unbound 1\\.19\\.2\\x00\\x36\\x125\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\xd4\\x126\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}\\x01\\xd4\\x127\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}$",
		.new = "^\\x00.\\x124.{0,60}unbound 1\\.19\\.2\\x00\\x36\\x125\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\xd4\\x126\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}\\x00\\x36\\x127\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00$",
		.sure = true,
	},
	{
		.border = UNBOUND_PADDING_1_22,
		.source = "unbound",
		.question = "padding",
		.number = 1,
		.old = "^\\x00.\\x124.{0,60}unbound 1\\.22\\.0\\x00\\x36\\x125\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\xd4\\x126\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}\\x01\\xd4\\x127\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}$",
		.new = "^\\x00.\\x124.{0,60}unbound 1\\.2[26]\\.\\d\\x00\\x36\\x125\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\xd4\\x126\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x01\\x9e\\x00\\x0c\\x01\\x9a\\x00{410}\\x00\\x36\\x127\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00$",
		.sure = true,
	},
	/* A wrong option behind a hundred others: the fix no longer reads that far. One behind 99
	   others is refused by both. */
	{
		.border = UNBOUND_CROWD,
		.source = "unbound",
		.question = "crowd",
		.number = 2,
		.whole =
			"^\\n\\x00\\x36\\x12\\x35\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\n+\\x00\\x26\\x12\\x36\\x81\\x81\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00\\n",
		.old = "^\\x00\\x26\\x12\\x37\\x81\\x81\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00$",
		.new = "^\\x00\\x36\\x12\\x37\\x85\\x80\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x01\\x09localhost\\x00\\x00\\x01\\x00\\x01\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x2a\\x30\\x00\\x04\\x7f\\x00\\x00\\x01\\x00\\x00\\x29\\x04\\xd0\\x00\\x00\\x00\\x00\\x00\\x00$",
		.sure = true,
	},
	/* The fix turns the old way to sign in off, whatever is in it. That part is another program
	   of the same package. */
	{
		.border = KRB5_FLAVOUR,
		.source = "krb5",
		.question = "flavour",
		.number = 0,
		.old = "^\\x80\\x00\\x00\\x14\\x11{4}\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x01$",
		.new = "^\\x80\\x00\\x00\\x14\\x11{4}\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x02$",
		.sure = true,
	},
	{
		.border = EXIM_LITERAL,
		.source = "exim4",
		.question = "literal",
		.number = 2,
		.whole = "^\\n220[^\\n]*\\n+501",
		.old = "^250",
		.new = "^501",
		.sure = true,
	},
	{
		.border = PROFTPD_QUOTED,
		.source = "proftpd-dfsg",
		.question = "quoted",
		.number = 2,
		.whole = "\\n200 NOOP",
		.old = "^200 NOOP",
		.new = "^500",
		.sure = true,
	},
	{
		.border = POSTFIX_CHUNK,
		.source = "postfix",
		.question = "chunk",
		.number = 3,
		.whole = "SIZE 10240000\\r.{0,2000}\\n503 5\\.5\\.1",
		.old = "^$",
		.new = "^503 5\\.5\\.1",
	},
	/* Without the fix there is no limit to the number of lines. With it the limit is 1000, and
	 * an owner who sets a higher one looks like one without it. A program behind it can refuse
	 * too, but not with the page of nginx. Another nginx behind it could. */
	{
		.border = NGINX_HEADS,
		.source = "nginx",
		.question = "heads",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 (?:[23]\\d\\d|40[1-9]) (?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nServer: nginx",
		.old = "^HTTP/1\\.1 (?:[23]\\d\\d|40[1-9]) .*?\\nServer: nginx",
		.new = "^HTTP/1\\.1 400 [^\\r\\n]{0,80}\\r\\nServer: nginx[^\\r\\n]{0,80}\\r\\n(?:[^\\r\\n]{1,200}\\r\\n){0,12}\\r\\n<html>.{0,600}<center>nginx",
		.cached = CACHE,
	},
	{
		.border = SQUID_MAIL,
		.source = "squid",
		.question = "http /",
		.number = 0,
		.old = "mailto:[^\\\"]{0,300}CacheErrorInfo",
		.new = "mailto:[^\\\"?]{0,300}\\\"",
	},
	{
		.border = SQUID_LINE_ENDS,
		.source = "squid",
		.question = "transfer",
		.number = 0,
		.whole =
			"^\\nHTTP/1\\.1 501 (?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nX-Squid-Error:",
		.old = "<pre>GET / HTTP/1\\.1\\n",
		.new = "<pre>GET / HTTP/1\\.1\\r\\n",
		.sure = true,
	},
	{
		.border = SQUID_TRANSFER,
		.source = "squid",
		.question = "transfer",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 501 (?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nX-Squid-Error:",
		.old = "^HTTP/1\\.1 (?:403|503) .*?\\nX-Squid-Error:",
		.new = "^HTTP/1\\.1 501 .*?\\nX-Squid-Error:",
		.sure = true,
	},
	{
		.border = SQUID_GOPHER,
		.source = "squid",
		.question = "gopher",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 400 (?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nX-Squid-Error: ERR_INVALID_URL",
		.old = "^HTTP/1\\.1 403 .*?\\nX-Squid-Error: ERR_ACCESS_DENIED",
		.new = "^HTTP/1\\.1 400 .*?\\nX-Squid-Error: ERR_INVALID_URL",
		.sure = true,
	},
	/* The fix forbids other pages to show this one in a frame. */
	{
		.border = TRANSMISSION_FRAME,
		.source = "transmission",
		.question = "http /transmission/rpc",
		.number = 0,
		.old = "^HTTP/1\\.1 (?:(?!\\r\\n\\r\\n|X-Frame-Options|Content-Security-Policy).)*\\nServer: Transmission\\r\\n(?:(?!\\r\\n\\r\\n|X-Frame-Options|Content-Security-Policy).)*\\r\\n\\r\\n",
		.new = "^HTTP/1\\.1 (?:(?!\\r\\n\\r\\n).)*\\nServer: Transmission\\r\\nX-Frame-Options: SAMEORIGIN\\r\\nContent-Security-Policy: frame-ancestors 'self'\\r\\n",
		.sure = true,
		.cached = CACHE,
	},
	{
		.border = MOSQUITTO_FIRST,
		.source = "mosquitto",
		.question = "first",
		.number = HUNG_UP,
		.old = "open",
		.new = "closed",
	},
	/* Only a server from before the fix signs with GMAC. One that does not can have a setting
	   against it, so that tells nothing. */
	{
		.border = SAMBA_SIGNING,
		.source = "samba",
		.question = "signing",
		.number = 0,
		.old = "\\x08\\x00\\x04\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x02\\x00",
		.new = "(?!)",
		.sure = true,
	},
	{
		.border = TOMCAT_CHUNKED,
		.source = "tomcat10",
		.question = "chunked",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 404 \\r(?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?HTTP Status 404",
		.old = "^HTTP/1\\.1 404 \\r.*?HTTP Status 404",
		.new = "^HTTP/1\\.1 400 \\r.*?HTTP Status 400",
		.sure = true,
	},
	{
		.border = TOMCAT_SHORT,
		.source = "tomcat10",
		.question = "short",
		.number = 1,
		.whole =
			"^\\n<!doctype html(?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?HTTP Status 404",
		.old = "^<!doctype html.*?HTTP Status 404",
		.new = "^<!doctype html.*?HTTP Status 400",
		.sure = true,
	},
	{
		.border = TOMCAT_RANGE,
		.source = "tomcat10",
		.question = "range",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 200 \\r(?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nAccept-Ranges: bytes",
		.old = "^HTTP/1\\.1 206 \\r",
		.new = "^HTTP/1\\.1 200 \\r",
		.sure = true,
	},
	{
		.border = RABBITMQ_OVERVIEW,
		.source = "rabbitmq-server",
		.question = "http /js/tmpl/overview.ejs",
		.number = ALL_ANSWERS,
		.old = "<%= vhosts\\[i\\]\\.name %>",
		.new = "\\A(?!.*<%= vhosts\\[i\\]\\.name %>).*<%= fmt_string\\(vhosts\\[i\\]\\.name\\) %>",
		.sure = true,
	},
	{
		.border = RABBITMQ_CONNECTION,
		.source = "rabbitmq-server",
		.question = "http /js/tmpl/connection.ejs",
		.number = ALL_ANSWERS,
		.old = "<%= connection\\.peer_cert_issuer %>",
		.new = "<%= fmt_string\\(connection\\.peer_cert_issuer\\) %>",
		.sure = true,
	},
	/* The fixed one hangs up here, and silence tells nothing. */
	{
		.border = VARNISH_TWO_HOSTS,
		.source = "varnish",
		.question = "two hosts",
		.number = 1,
		.whole = "^\\nHTTP/1\\.1 400 Bad Request",
		.old = "^HTTP/1\\.1 \\d.*?\\nX-Varnish:",
		.new = "(?!)",
		.sure = true,
		.sure_port = 6081,
	},
	{
		.border = VARNISH_NO_HOST,
		.source = "varnish",
		.question = "no host",
		.number = 1,
		.whole =
			"^\\nHTTP/1\\.1 \\d(?:(?!\\nHTTP/1\\.|(?<!\\r)\\n<!doctype).)*?\\nX-Varnish:",
		.old = "^HTTP/1\\.1 \\d.*?\\nX-Varnish:",
		.new = "^HTTP/1\\.1 400 Bad Request\\r\\n\\r\\n$",
		.sure = true,
		.sure_port = 6081,
	},
	/* Ubuntu 22.04 and 24.04 greet with 31.0 and Debian with 32.0, so there a copy from the
	 * other one does not count. The last answer exists only behind the real OK, and must be
	 * nothing but the words of rsync: a program of the owner that runs before the transfer can
	 * add its own text. */
	{
		.border = RSYNC_3_2_8,
		.source = "rsync",
		.question = "rule",
		.number = 5,
		.whole = "^\\n@RSYNCD: 31\\.0 sha512",
		.old = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.new = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.2\\.8\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.sure = true,
	},
	{
		.border = RSYNC_3_5_AFTER_3_2,
		.source = "rsync",
		.question = "rule",
		.number = 5,
		.whole = "^\\n@RSYNCD: 32\\.0",
		.old = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.new = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.5\\.0\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.sure = true,
	},
	{
		.border = RSYNC_3_5_AFTER_3_4,
		.source = "rsync",
		.question = "rule",
		.number = 5,
		.whole = "^\\n@RSYNCD: 32\\.0",
		.old = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.4\\.1\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.new = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(\\d+\\) \\[sender=3\\.5\\.0\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.sure = true,
	},
	{
		.border = RSYNC_LINE_1213_UBUNTU,
		.source = "rsync",
		.question = "rule",
		.number = 5,
		.whole = "^\\n@RSYNCD: 31\\.0 sha512",
		.old = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(1212\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.new = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(1213\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.sure = true,
	},
	{
		.border = RSYNC_LINE_1213_DEBIAN,
		.source = "rsync",
		.question = "rule",
		.number = 5,
		.whole = "^\\n@RSYNCD: 32\\.0",
		.old = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(1212\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.new = "\\A(?:.{4})?(?:\\x04\\0\\0\\(.{4})?[\\x1e\\x20]\\0\\0\\nUnknown filter rule: `?lab rule'?\\n.\\0\\0\\nrsync error: syntax or usage error \\(code 1\\) at exclude\\.c\\(1213\\) \\[sender=3\\.2\\.7\\]\\n(?:\\x04\\0\\0\\]\\x01\\0\\0\\0)?\\z",
		.sure = true,
	},
	{
		.border = RSYNC_LINE_1159,
		.source = "rsync",
		.question = "refusal",
		.number = 4,
		.old = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(1150\\) \\[Receiver=3\\.2\\.7\\]\\n\\z",
		.new = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(11(?:59|68)\\) \\[Receiver=3\\.2\\.7\\]\\n\\z",
		.sure = true,
	},
	{
		.border = RSYNC_LINE_1168,
		.source = "rsync",
		.question = "refusal",
		.number = 4,
		.old = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(11(?:50|59)\\) \\[Receiver=3\\.2\\.7\\]\\n\\z",
		.new = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(1168\\) \\[Receiver=3\\.2\\.7\\]\\n\\z",
		.sure = true,
	},
	{
		.border = RSYNC_LINE_3_4_1,
		.source = "rsync",
		.question = "refusal",
		.number = 4,
		.old = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(1150\\) \\[Receiver=3\\.4\\.1\\]\\n\\z",
		.new = "\\A(?:.{4})?\\x1b\\0\\0\\x08ERROR: module is read only\\n.\\0\\0\\x08rsync error: syntax or usage error \\(code 1\\) at main\\.c\\(11(?:59|68)\\) \\[Receiver=3\\.4\\.1\\]\\n\\z",
		.sure = true,
	},
};
const size_t n_marks = sizeof(marks) / sizeof(*marks);

/* The library behind TLS: services that use it, what comes before the last answer, the last answer
 * before and after the fix */
const struct library libraries[] = {
	{ OPENSSL_LIBRARY, "openssl", "library", "\\A(?:postfix|apache2|nginx)\\z",
	  "(?s)^\\x16\\x03\\x03.*\\x0e\\x00\\x00\\x00$", "^\\x15\\x03\\x03\\x00\\x02\\x02\\x50",
	  "^\\x15\\x03\\x03\\x00\\x02\\x02\\x14" },
	{ OPENSSL_ZERO, "openssl", "library zero", "\\A(?:postfix|apache2|nginx)\\z", "^(?:220 |$)",
	  "^\\x15\\x03\\x03\\x00\\x02\\x02\\x50", "^\\x15\\x03\\x03\\x00\\x02\\x02\\x2f" },
	{ OPENSSL_PLAIN, "openssl", "library plain", "\\A(?:postfix|apache2)\\z", "^(?:220 |$)",
	  "^\\x15\\x03\\x03\\x00\\x02\\x02\\x16", "(?!)" },
};
const size_t n_libraries = sizeof(libraries) / sizeof(*libraries);

/* How a package of SSH can end that somebody changed. Everything else counts as made for another
 * release: there is no end of ways to write that down. */
#define CHANGED "(?:\\+b\\d+)?(?:[.+~](?i:(?:fips|esm)\\d*|(?:local|ppa)\\d?)(?:\\.\\d+)*)*\\z"

/* What the lines in the files of the systems mean to the program. The names come from
 * systems/list.h. */
#define SYSTEM(...) { __VA_ARGS__ },
#define NAME(kin, digits, word) \
	.family = kin, .number = digits, .code = word, .name = kin " " digits,
#define RELEASED(day) .released = day,
#define UPDATES_UNTIL(day) .until = day,
#define REPAIRS(least) .repairs = least,
#define REPAIRED(source, cve, version) /* only for the patch data */
#define BACKPORT(sign) .backport = sign,
#define OWN_SSH(end, whole) .ssh_end = end CHANGED, .ssh = whole CHANGED,
/* A package built again for another release has its name at the end, so the last one counts. */
#define OWN_MARK(pattern) .mark = "(?i:" pattern ")(?!.*" MARK ")",
#define GREETING(pattern) .greeting = pattern,
#define OWN_POSTFIX(yes) .own_postfix = yes,
#define BORDER(rule, before, after) .borders[rule] = { before, after },
const struct system systems[SYSTEMS] = {
#include "systems/list.h"
};
