#!/bin/bash
# Packages carry the date of their last change: files that the build made or changed have exactly that date.
# A web server tells the date of a file (Last-Modified), and so which package it comes from. Lists, inside one
# computer, the date of each package and which of the files that a web server can show have it.
for package in apache2-data apache2 cups cups-daemon cups-server-common tomcat9-root tomcat10-root tomcat9 tomcat10 nginx-common nginx-core nginx lighttpd icecast2 \
    transmission-common cockpit-ws cockpit-bridge influxdb haproxy privoxy php-common redis-server postgresql-common; do
    log=$(ls /usr/share/doc/$package/changelog.Debian.gz 2> /dev/null) || continue
    line=$(zcat "$log" | grep -m1 '^ -- ' | sed 's/.*>  *//')
    stamp=$(date -d "$line" +%s) version=$(dpkg-query -W -f '${source:Version}' $package)
    echo "$package $version $(date -u -d @$stamp '+%a, %d %b %Y %T GMT')"
    dpkg -L $package | grep -E '^/usr/share/(apache2/icons|cups|tomcat|icecast2|transmission|cockpit|nginx|lighttpd)' | while read -r f; do
        [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %Y "$f")" = "$stamp" ] && echo "    $f"
    done | head -8
done
