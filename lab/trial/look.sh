echo "##### $(hostname) $(. /etc/os-release; echo $PRETTY_NAME)"
if command -v munin-node > /dev/null; then
    dpkg-query -W munin-node libnet-server-perl libnet-cidr-perl 2>&1
    grep -v '^#' /etc/munin/munin-node.conf | grep .; ls -la /var/log/munin; tail -5 /var/log/munin/munin-node.log
    grep -i exec /usr/lib/systemd/system/munin-node.service
    echo "--- by hand"; timeout 8 munin-node --foreground --debug 2>&1 | tail -15; echo "ended with ${PIPESTATUS[0]}"
    echo "--- only IPv4"; sed -i 's/^host \*/host 0.0.0.0/' /etc/munin/munin-node.conf; systemctl reset-failed munin-node; systemctl restart munin-node; sleep 3; systemctl is-active munin-node
fi
if command -v xrdp > /dev/null; then
    dpkg-query -W xrdp; journalctl -q --no-pager -o short-monotonic -u xrdp-sesman -u xrdp | tail -25
    tail -8 /var/log/xrdp-sesman.log /var/log/xrdp.log; ls -la /run/xrdp /etc/xrdp | head -30
    echo "--- again"; systemctl reset-failed; systemctl restart xrdp-sesman xrdp; sleep 3; systemctl is-active xrdp-sesman xrdp; ss -ltnp | grep 33
fi
