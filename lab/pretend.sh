#!/bin/bash
# Runs inside a guarded computer and writes the log lines of failed logins that never happened, in the way
# that the services write them. Usage: pretend.sh ADDRESS sshd|others TIMES
from=$1
# Older fail2ban reads the files of rsyslog. Newer reads the journal and looks at the unit that wrote a line.
say() {  # unit, name of the program, facility, text
    logger -p "$3.info" -t "$2[99]" "$4"
    group=$(systemctl show -p ControlGroup --value "$1")
    [ -z "$group" ] || ( echo $BASHPID > "/sys/fs/cgroup$group/cgroup.procs"; (echo "$4"; sleep 2) | systemd-cat -t "${2%%/*}" )  # too short a life and the journal misses the unit
}
for i in $(seq "$3"); do
    if [ "$2" = sshd ]; then
        say ssh.service sshd auth "Failed password for root from $from port 4000$i ssh2"
    else
        say postfix.service postfix/smtpd mail "NOQUEUE: reject: RCPT from unknown[$from]: 554 5.7.1 <x@lab.test>: Relay access denied; from=<a@lab.test> to=<x@lab.test> proto=ESMTP helo=<x>"
        say dovecot.service dovecot mail "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<nobodyhere>, method=PLAIN, rip=$from, lip=172.30.0.9, session=<x>"
        echo "$(date '+%a %b %e %T %Y') [pid 9] [nobodyhere] FAIL LOGIN: Client \"$from\"" >> /var/log/vsftpd.log
        [ -d /var/log/apache2 ] && echo "[$(date '+%a %b %d %T.000000 %Y')] [auth_basic:error] [pid 9:tid 9] [client $from:4000] AH01618: user nobodyhere not found: /x" >> /var/log/apache2/error.log
        [ -d /var/log/nginx ] && echo "$(date '+%Y/%m/%d %T') [error] 9#9: *1 user \"nobodyhere\" was not found in \"/x\", client: $from, server: x, request: \"GET / HTTP/1.1\", host: \"x\"" >> /var/log/nginx/error.log
        [ -d /var/log/proftpd ] && echo "$(date '+%F %T,000') lab proftpd[9] lab ($from[$from]): USER nobodyhere: no such user found from $from [$from] to 172.30.0.9:21" >> /var/log/proftpd/proftpd.log
    fi
    sleep 1
done
sleep 5
