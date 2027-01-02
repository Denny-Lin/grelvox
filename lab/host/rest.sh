#!/bin/bash
# Installs many less common services, each only if the distribution has it, and lets them take connections
# from the network. systemd starts them, as on a real computer. Each keeps the texts it shows by default.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq -y install openssl dns-root-data > /dev/null  # Unbound does not start without the second
# Two Tomcats would want the same port, so each computer has one: where there is a Tomcat 11, those of these days have it.
tomcat=tomcat10
case ${2:-} in now | 20260716) ! apt-cache show tomcat11 > /dev/null 2>&1 || tomcat=tomcat11 ;; esac
for p in openssh-server exim4-daemon-light lighttpd $tomcat tomcat9 rabbitmq-server zookeeperd nats-server etcd-server \
    influxdb asterisk kamailio prosody ngircd tigervnc-standalone-server inetutils-telnetd openbsd-inetd krb5-kdc krb5-admin-server \
    freeradius nagios-nrpe-server munin-node git subversion distcc minidlna unbound pdns-server pdns-backend-bind pdns-recursor nsd \
    dnsmasq beanstalkd gearman-job-server tgt docker-registry cockpit-ws varnish tinyproxy privoxy firebird3.0-server firebird4.0-server \
    dropbear-bin prometheus-node-exporter prometheus-node-exporter-collectors prometheus zabbix-agent ntpsec tftpd-hpa rpcbind pure-ftpd icecast2 mpd \
    mumble-server clamav-daemon spamd spamassassin nut-server coturn pgbouncer transmission-daemon bacula-fd \
    cyrus-imapd cyrus-pop3d valkey-server apcupsd inn2; do
    apt-cache show "$p" > /dev/null 2>&1 || { echo "$p not in this distribution" >> /lab/skipped; continue; }
    timeout 600 apt-get -qq -y install --no-install-recommends "$p" > /tmp/out 2>&1 || { echo "$p not installed: $(tail -1 /tmp/out)" >> /lab/skipped; dpkg --configure -a > /dev/null 2>&1; }
done
apt-get -qq -y -f install > /dev/null 2>&1
dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${source:Package} ${source:Version}\n' | sed -n 's/^installed //p' > /lab/packages || exit 1

put() { mkdir -p "$(dirname "$1")"; cat > "$1"; }
edit() { [ -f "$1" ] && sed -i "$2" "$1" || echo "no file $1" >> /lab/skipped; }
unit() {   # unit NAME COMMAND...: a service for a program that has none
    local n=$1; shift
    printf '[Unit]\nAfter=network.target\n[Service]\nExecStart=%s\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' "$*" > "/etc/systemd/system/lab-$n.service"
    systemctl enable "lab-$n" > /dev/null 2>&1
}
option() { mkdir -p "/etc/systemd/system/$1.service.d"; printf '[Service]\nExecStart=\nExecStart=%s\n' "$2" > "/etc/systemd/system/$1.service.d/lab.conf"; }

edit /etc/exim4/update-exim4.conf.conf "s/^dc_eximconfig_configtype=.*/dc_eximconfig_configtype='internet'/; s/^dc_local_interfaces=.*/dc_local_interfaces='0.0.0.0'/"
update-exim4.conf 2> /dev/null
rabbitmq-plugins enable --offline rabbitmq_management > /tmp/out 2>&1 || echo "no web pages of rabbitmq: $(tail -1 /tmp/out)" >> /lab/skipped
if [ "${1:-no}" = yes ]; then  # Tomcat without its version
    for t in 9 10 11; do [ ! -d /etc/tomcat$t ] || edit /etc/tomcat$t/server.xml 's#</Host>#<Valve className="org.apache.catalina.valves.ErrorReportValve" showReport="false" showServerInfo="false" /></Host>#'; done
fi
edit /etc/nats-server.conf 's/127.0.0.1/0.0.0.0/'
printf 'ETCD_LISTEN_CLIENT_URLS="http://0.0.0.0:2379"\nETCD_ADVERTISE_CLIENT_URLS="http://127.0.0.1:2379"\n' >> /etc/default/etcd
edit /etc/kamailio/kamailio.cfg 's/^#\?listen=.*//'
[ -f /etc/kamailio/kamailio.cfg ] && sed -i '0,/^####### Global/s//listen=udp:0.0.0.0:5070\nlisten=tcp:0.0.0.0:5070\n&/' /etc/kamailio/kamailio.cfg
edit /etc/default/kamailio 's/^#\?RUN_KAMAILIO=.*/RUN_KAMAILIO=yes/'
printf '#:LABEL: internal\ntelnet stream tcp nowait root /usr/sbin/telnetd telnetd\n' >> /etc/inetd.conf
printf '[libdefaults]\ndefault_realm = LAB.TEST\n[realms]\nLAB.TEST = {\n kdc = localhost\n}\n' > /etc/krb5.conf
[ -d /etc/krb5kdc ] && touch /etc/krb5kdc/kadm5.acl  # the administration does not start without it
command -v kdb5_util > /dev/null && kdb5_util create -s -r LAB.TEST -P labpassword > /dev/null 2>&1
edit /etc/nagios/nrpe.cfg 's/^allowed_hosts=.*/allowed_hosts=172.30.0.0\/24/'
echo 'cidr_allow 172.30.0.0/24' >> /etc/munin/munin-node.conf
mkdir -p /srv/git /srv/svn; svnadmin create /srv/svn/lab 2> /dev/null; git init -q --bare /srv/git/lab.git; touch /srv/git/lab.git/git-daemon-export-ok
unit git "/usr/bin/git daemon --reuseaddr --base-path=/srv/git"
unit svn "/usr/bin/svnserve -d --foreground -r /srv/svn"
edit /etc/default/distcc 's/^STARTDISTCC=.*/STARTDISTCC="true"/; s/^ALLOWEDNETS=.*/ALLOWEDNETS="172.30.0.0\/24"/; s/^LISTENER=.*/LISTENER=""/'
openssl req -x509 -newkey rsa:2048 -nodes -days 3000 -subj /CN=lab.test -keyout /etc/unbound/lab.key -out /etc/unbound/lab.pem 2> /dev/null; chown unbound /etc/unbound/lab.key
put /etc/unbound/unbound.conf.d/lab.conf <<< $'server:\n port: 5301\n interface: 0.0.0.0\n interface: 0.0.0.0@853\n tls-port: 853\n tls-service-key: /etc/unbound/lab.key\n tls-service-pem: /etc/unbound/lab.pem\n access-control: 0.0.0.0/0 allow'
[ -d /etc/powerdns ] && printf 'local-address=0.0.0.0\nlocal-port=5302\n' > /etc/powerdns/pdns.d/lab.conf
case "$(pdns_recursor --version 2>&1)" in
    *"Recursor 4."*) printf 'local-address=0.0.0.0\nlocal-port=5303\n' > /etc/powerdns/recursor.conf ;;
    *"Recursor "*) rm -f /etc/powerdns/recursor.conf; printf 'incoming:\n  listen: [0.0.0.0]\n  port: 5303\n' > /etc/powerdns/recursor.yml ;;
esac
put /etc/nsd/nsd.conf.d/lab.conf <<< $'server:\n ip-address: 0.0.0.0\n port: 5304'
put /etc/dnsmasq.d/lab.conf <<< $'port=53\nbind-interfaces\nno-resolv'
systemctl disable systemd-resolved unbound-resolvconf > /dev/null 2>&1
edit /etc/default/beanstalkd 's/^BEANSTALKD_LISTEN_ADDR=.*/BEANSTALKD_LISTEN_ADDR=0.0.0.0/'
edit /etc/default/gearman-job-server 's/--listen=[^ "]*/--listen=0.0.0.0/'
# systemd never hears that it has started, and would start it again every 90 seconds.
mkdir -p /etc/systemd/system/gearman-job-server.service.d
printf '[Service]\nTimeoutStartSec=infinity\n' > /etc/systemd/system/gearman-job-server.service.d/lab.conf
systemctl disable cockpit.socket > /dev/null 2>&1; rm -f /lib/systemd/system/cockpit.socket
unit cockpit "$(ls /usr/lib/cockpit/cockpit-ws /usr/libexec/cockpit-ws 2> /dev/null | head -1) --no-tls -p 9095"
edit /etc/tinyproxy/tinyproxy.conf 's/^Allow .*//'
edit /etc/privoxy/config 's/^listen-address.*//' && echo 'listen-address 0.0.0.0:8118' >> /etc/privoxy/config
for v in 3.0 4.0; do [ ! -d /etc/firebird/$v ] || edit /etc/firebird/$v/firebird.conf 's/^#\?RemoteBindAddress.*/RemoteBindAddress =/'; done
mkdir -p /etc/dropbear; unit dropbear "/bin/sh -c 'exec \$(command -v dropbear) -F -R -p 2222'"
edit /etc/zabbix/zabbix_agentd.conf 's/^Server=.*/Server=0.0.0.0\/0/'
echo 'restrict 172.30.0.0 mask 255.255.255.0' >> /etc/ntpsec/ntp.conf
[ -d /etc/pure-ftpd/conf ] && echo '2121' > /etc/pure-ftpd/conf/Bind && echo ',2121' > /etc/pure-ftpd/conf/Bind
edit /etc/default/icecast2 's/^ENABLE=.*/ENABLE=true/'
edit /etc/mpd.conf 's/^bind_to_address.*/bind_to_address "0.0.0.0"/'
printf 'TCPSocket 3310\nTCPAddr 0.0.0.0\n' >> /etc/clamav/clamd.conf
edit /etc/default/spamd 's/^OPTIONS=.*/OPTIONS="-i 0.0.0.0 -A 172.30.0.0\/24 --create-prefs --max-children 1"/'
edit /etc/default/spamassassin 's/^OPTIONS=.*/OPTIONS="-i 0.0.0.0 -A 172.30.0.0\/24 --create-prefs --max-children 1"/; s/^ENABLED=.*/ENABLED=1/'
edit /etc/nut/nut.conf 's/^MODE=.*/MODE=netserver/'
echo 'LISTEN 0.0.0.0 3493' >> /etc/nut/upsd.conf
printf '[dummy]\n driver = dummy-ups\n port = /etc/nut/dummy.dev\n' >> /etc/nut/ups.conf; echo 'ups.status: OL' > /etc/nut/dummy.dev
edit /etc/pgbouncer/pgbouncer.ini 's/^listen_addr.*/listen_addr = */'
edit /etc/transmission-daemon/settings.json 's/"rpc-whitelist-enabled": true/"rpc-whitelist-enabled": false/; s/"rpc-port": [0-9]*/"rpc-port": 9092/'
edit /etc/bacula/bacula-fd.conf 's/FDAddress = .*/FDAddress = 0.0.0.0/'
edit /etc/valkey/valkey.conf 's/^bind .*/bind 0.0.0.0/; s/^protected-mode yes/protected-mode no/'
edit /etc/apcupsd/apcupsd.conf 's/^NISIP .*/NISIP 0.0.0.0/'
edit /etc/default/apcupsd 's/^ISCONFIGURED=.*/ISCONFIGURED=yes/'
unit vnc "/usr/bin/Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile /etc/lab-vnc -localhost=0"
printf 'labpass\n' | tigervncpasswd -f > /etc/lab-vnc 2> /dev/null || printf 'labpass\n' | vncpasswd -f > /etc/lab-vnc 2> /dev/null
for s in exim4 lighttpd tomcat11 tomcat10 tomcat9 rabbitmq-server zookeeper nats-server etcd influxdb asterisk kamailio prosody \
    ngircd inetd krb5-kdc krb5-admin-server freeradius nagios-nrpe-server munin-node inn2 distcc minidlna unbound pdns pdns-recursor nsd cyrus-imapd dnsmasq beanstalkd \
    gearman-job-server tgt docker-registry varnish tinyproxy privoxy firebird3.0 firebird4.0 prometheus-node-exporter prometheus \
    zabbix-agent ntpsec tftpd-hpa rpcbind pure-ftpd icecast2 mpd mumble-server clamav-daemon spamd spamassassin \
    nut-server coturn pgbouncer transmission-daemon bacula-fd valkey-server apcupsd ssh; do
    systemctl enable "$s" > /dev/null 2>&1
done
exit 0
