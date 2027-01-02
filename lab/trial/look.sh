echo "##### $(hostname) $(. /etc/os-release; echo $PRETTY_NAME)"
systemctl --failed --no-legend --no-pager
for u in lab-inetd lab-clamd munin-node distcc inn2 cyrus-imapd nut-server asterisk clamav-freshclam privoxy; do
    echo "=== $u: $(systemctl is-enabled $u 2>&1 | head -1) $(systemctl is-active $u)"
    systemctl is-active -q $u || journalctl -q --no-pager -o cat -u $u | tail -12
done
cat /lab/skipped; tail -4 /var/log/munin/munin-node.log; ls /etc/systemd/system | head -60 | tr '\n' ' '; [ -f /usr/lib/systemd/system/distcc.service ] && cat /usr/lib/systemd/system/distcc.service | grep -i exec
free -m | sed -n 2p
