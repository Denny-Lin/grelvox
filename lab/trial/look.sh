echo "##### $(hostname) $(. /etc/os-release; echo $PRETTY_NAME) $(uname -r)"
systemctl is-active mariadb lab-dbuser; ss -ltn | grep 3306; ls /var/lib/mysql | head -20 | tr '\n' ' '
journalctl -q --no-pager -o cat -u mariadb | grep -v Note | tail -20; mysql -e 'select user, host, plugin from mysql.user' 
