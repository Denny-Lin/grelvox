echo "##### $(hostname) $(. /etc/os-release; echo $PRETTY_NAME) $(uname -r)"
systemctl --failed --no-legend --no-pager; dpkg-query -W 'mariadb-server*' liburing2 2>/dev/null
journalctl -q --no-pager -o cat -u mariadb | tail -40; tail -40 /var/log/mysql/error.log; ls -la /var/lib/mysql | head; cat /etc/mysql/mariadb.conf.d/99-lab.cnf
echo "--- again"; systemctl reset-failed; systemctl restart mariadb; sleep 4; systemctl is-active mariadb
echo "--- without the new way to read files"; printf '[mysqld]\ninnodb_use_native_aio = 0\n' > /etc/mysql/mariadb.conf.d/99-try.cnf; systemctl reset-failed; systemctl restart mariadb; sleep 4; systemctl is-active mariadb; ss -ltn | grep 3306
