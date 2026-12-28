#!/bin/sh
# Stands in for nginx in the SSH test. It rejects any loaded file that contains BROKEN.
echo "nginx $*" >> "$FAKE/calls"
c="$FAKE/vps/nginx"
loaded() { for f in "$c/nginx.conf" "$c"/sites-enabled/* "$c"/conf.d/*.conf "$c"/other/*; do if [ -f "$f" ]; then echo "$f"; fi; done; }
case "$1" in
  -v) echo "nginx version: nginx/1.24.0 (Ubuntu)" >&2 ;;
  -V) if [ -f "$FAKE/bare" ]; then echo "configure arguments: --prefix=$FAKE/vps/bare" >&2; exit; fi
    echo "configure arguments: --prefix=/usr/share/nginx --conf-path=$c/nginx.conf --pid-path=$c/none --error-log-path=$c/error.log" >&2 ;;
  -t|-T)
    bad=$(loaded | while IFS= read -r f; do if grep -q BROKEN "$f"; then echo "$f"; fi; done)
    if [ -n "$bad" ]; then echo "nginx: [emerg] unknown directive \"BROKEN\" in $bad:1" >&2; exit 1; fi
    need=$(loaded | while IFS= read -r f; do sed -n 's/^# needs //p' "$f"; done)
    if [ -n "$need" ] && [ ! -e "$need" ]; then echo "nginx: [emerg] open() \"$need\" failed" >&2; exit 1; fi
    echo "nginx: configuration file $c/nginx.conf test is successful" >&2
    if [ "$1" = -T ]; then loaded | while IFS= read -r f; do echo "# configuration file $f:"; cat "$f"; echo; done; fi ;;
  -s) if [ "$2" = quit ]; then rm -f "$c/pid"; fi
    if loaded | while IFS= read -r f; do cat "$f"; done | grep -q BUSY; then echo '[emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)' >> "$c/error.log"; fi ;;
  "") echo self > "$c/pid" ;; # /proc/self always exists.
esac
