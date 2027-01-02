echo "##### $(hostname) $(. /etc/os-release; echo $PRETTY_NAME)"
systemctl --failed --no-legend --no-pager
if command -v xrdp > /dev/null; then
    dpkg-query -W nut-server systemd; grep -rls 'daemon-reload' /usr/libexec/nut* /usr/lib/nut /lib/nut /usr/sbin/nut* /usr/lib/systemd/system/nut* | sort -u
    systemctl is-enabled nut-driver-enumerator.service nut-driver-enumerator.path; systemctl is-active xrdp nut-server
    echo "--- a normal start"; systemctl stop xrdp; systemctl start --no-block xrdp; sleep 9; systemctl is-active xrdp
    echo "--- settings loaded again in the middle"; systemctl stop xrdp; systemctl start --no-block xrdp; sleep 0.7; systemctl daemon-reload; sleep 9; systemctl is-active xrdp
    echo "--- NUT does it itself"; systemctl unmask nut-driver-enumerator.service; systemctl stop xrdp; systemctl reset-failed; systemctl start --no-block xrdp; sleep 0.7; systemctl start nut-driver-enumerator.service; sleep 9; systemctl is-active xrdp
    journalctl -q --no-pager -o short-monotonic | grep -i 'reload\|enumerator' | tail -12
fi
