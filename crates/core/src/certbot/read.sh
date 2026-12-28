# Certbot of a server, only reading. Every line is a word and values in base64, and one that fails leaves
# out nothing else. It never opens a private key. $etc, $run and $logs come from the caller.
trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin"; TZ=UTC; export PATH TZ
has() { command -v "$1" >/dev/null 2>&1; }
b64() { base64 | tr -d '\n'; }
lim() { s=$1; shift; if has timeout; then timeout -k 2 "$s" "$@"; else "$@"; fi; }
say() { printf '%s %s\n' "$1" "$(printf %s "$2" | b64)"; }
if [ "$(id -u)" = 0 ]; then echo 'root -'; fi
if [ -r "$etc/os-release" ]; then say system "$(cat "$etc/os-release")"; fi
if has certbot; then echo 'certbot -'; say version "$(lim 15 certbot --version 2>&1 | tail -n 1)"; fi
say now "$(date +%s)"

le="$etc/letsencrypt"
for a in "$le"/accounts/acme-v02.api.letsencrypt.org/directory/*/regr.json; do if [ -f "$a" ]; then echo 'account -'; break; fi; done
for h in "$le"/renewal-hooks/deploy/* "$le"/renewal-hooks/post/*; do if [ -x "$h" ]; then echo 'hooks -'; break; fi; done
{ for c in "$le"/renewal/*.conf; do if [ -f "$c" ]; then basename "$c" .conf; fi; done
  for d in "$le"/live/*/; do if [ -d "$d" ]; then basename "$d"; fi; done; } | sort -u | head -n 200 | while IFS= read -r n; do
  f="$le/live/$n/fullchain.pem"
  text=$(openssl x509 -noout -issuer -enddate -in "$f" 2>/dev/null; openssl x509 -noout -text -in "$f" 2>/dev/null | grep -o 'DNS:[^, ]*')
  printf 'cert %s %s %s\n' "$(printf %s "$n" | b64)" "$(printf %s "$text" | b64)" "$(cat "$le/renewal/$n.conf" 2>/dev/null | b64)"
done

# The lines of the loaded configuration that name a certificate, also from the pieces that sites include.
if has nginx; then
  lim 20 nginx -T 2>/dev/null | awk -v le="$le/live/" -v old="$le/archive/" '/^# configuration file .*:$/ { f = substr($0, 22, length($0) - 22); next } /^[ \t]*#/ { next } index($0, le) || index($0, old) { print f; print }' | while IFS= read -r f && IFS= read -r l; do
    printf 'uses %s %s %s\n' "$(printf %s "$f" | b64)" "$(readlink -f "$f" | b64)" "$(printf %s "$l" | b64)"
  done
fi

if has systemctl && [ -d "$run/systemd/system" ]; then
  echo 'systemd -'
  for u in certbot-renew.timer certbot.timer snap.certbot.renew.timer; do
    t=$(lim 5 systemctl show "$u" -p LoadState -p ActiveState -p UnitFileState -p NextElapseUSecRealtime -p LastTriggerUSec 2>/dev/null)
    case "$t" in *LoadState=loaded*) printf 'timer %s %s\n' "$(printf %s "$u" | b64)" "$(printf %s "$t" | b64)";; esac
  done
fi
for f in "$etc"/crontab "$etc"/cron.d/* "$etc"/cron.daily/* "$etc"/cron.weekly/* /var/spool/cron/root /var/spool/cron/crontabs/root; do
  if [ -f "$f" ] && [ -r "$f" ]; then
    l=$(grep -E '^[^#]*certbot' "$f" | head -n 1)
    if [ -n "$l" ]; then printf 'cron %s %s\n' "$(printf %s "$f" | b64)" "$(printf %s "$l" | b64)"; fi
  fi
done

# Each run of certbot leaves a file of its own. The times are in the zone of the server.
unset TZ; say zone "$(date +%z)"
ls -1t "$logs"/letsencrypt.log* 2>/dev/null | head -n 40 | while IFS= read -r f; do
  l=$(tail -c 2000000 "$f" 2>/dev/null | grep -aE 'certbot version|:Arguments: |Processing |not yet due|\((success|failure|skipped|parsefail)\)|:(ERROR|CRITICAL):|^ *(Domain|Type|Detail|Hint): |Successfully received|Congratulations|Failed to renew|unexpected error|renewal failures|No renewals|Another instance' | cut -c1-600 | head -n 150)
  if [ -n "$l" ]; then say run "$l"; fi
done
exit 0
