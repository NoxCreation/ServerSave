#!/bin/sh
# Stands in for the tools around certbot in the SSH test, by the name it is called with. Certificates are
# real ones, signed by nobody, and no private key is written.
echo "$(basename "$0") $*" >> "$FAKE/calls"
le="$FAKE/vps/etc/letsencrypt"; dns=$(cat "$FAKE/dns" 2>/dev/null || echo 203.0.113.9)
value() { k=$1; shift; while [ $# -gt 0 ]; do if [ "$1" = "$k" ]; then echo "$2"; return; fi; shift; done; }
has() { k=$1; shift; for a in "$@"; do if [ "$a" = "$k" ]; then return 0; fi; done; return 1; }
issue() { # NAME DAYS DOMAINS
  mkdir -p "$le/live/$1" "$le/renewal" "$le/accounts/acme-v02.api.letsencrypt.org/directory/x"
  touch "$le/accounts/acme-v02.api.letsencrypt.org/directory/x/regr.json"
  /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days "$2" -keyout /dev/null -out "$le/live/$1/fullchain.txt" \
    -subj "/O=Let's Encrypt/CN=R11" -addext "subjectAltName=$3" 2>/dev/null
  printf 'version = 3.1.0\n[renewalparams]\nauthenticator = webroot\n' > "$le/renewal/$1.conf"
}
case "$(basename "$0")" in
certbot)
  case "$1" in --version) echo "certbot 3.1.0"; exit;; esac
  if [ -f "$FAKE/slow" ]; then echo "Working"; /usr/bin/sleep "$(cat "$FAKE/slow")"; fi
  if [ -f "$FAKE/refuse-$1" ]; then cat "$FAKE/refuse-$1" >&2; exit 1; fi
  n=$(value --cert-name "$@")
  if has --dry-run "$@"; then echo "The dry run was successful."; exit; fi
  case "$1" in
    certonly) all=; while [ $# -gt 0 ]; do if [ "$1" = -d ]; then all="$all${all:+,}DNS:$2"; fi; shift; done
      issue "$n" 90 "$all"; echo "Successfully received certificate."; echo "Certificate is saved at: $le/live/$n/fullchain.pem" ;;
    renew) if has --force-renewal "$@"; then issue "$n" 91 "DNS:$n"; else echo "Certificate not yet due for renewal"; fi ;;
    revoke|delete) rm -rf "$le/live/$n" "$le/renewal/$n.conf" ;;
  esac ;;
openssl)
  case "$*" in *s_client*) exit;; esac
  for a in "$@"; do shift; case "$a" in */fullchain.pem) a="${a%pem}txt";; esac; set -- "$@" "$a"; done
  exec /usr/bin/openssl "$@" ;;
systemctl)
  case "$1" in
    show) if [ "$2" = certbot-renew.timer ] && [ -f "$FAKE/timer" ]; then cat "$FAKE/timer"; else echo LoadState=not-found; fi ;;
    enable) printf 'LoadState=loaded\nActiveState=active\nNextElapseUSecRealtime=Sun 2026-12-27 03:41:00 UTC\n' > "$FAKE/timer" ;;
    *) exit 1 ;;
  esac ;;
getent) if [ "$1" = ahosts ]; then echo "$dns STREAM $2"; fi ;;
ip) echo "2: eth0    inet 203.0.113.9/24 brd x scope global eth0" ;;
dnf) if [ -f "$FAKE/refuse-dnf" ]; then echo "Error: no space left"; exit 1; fi
  echo "Installed: $3"; if [ "$3" = certbot ]; then cp "$FAKE/bin/openssl" "$FAKE/bin/certbot"; fi ;;
curl)
  out=$(value -o "$@"); for url in "$@"; do :; done
  case "$url" in
    */.well-known/acme-challenge/*)
      f="$FAKE/vps/www/.well-known/${url##*/.well-known/}"; printf other > "$out"
      if [ "$dns" = 203.0.113.9 ] && grep -q acme-challenge "$FAKE"/vps/nginx/conf.d/*.conf && [ -f "$f" ]; then
        cat "$f" > "$out"; printf 200
      else printf 404; fi ;;
    https://*) if [ -f "$FAKE/closed" ]; then echo "curl: (7) Failed to connect" >&2; printf 000; exit 7; fi; printf 200 ;;
    *) case "$*" in
        *redirect_url*) if [ -f "$FAKE/forces" ]; then printf 'https://shop.dev/'; fi ;;
        *) printf 200 ;;
      esac ;;
  esac ;;
esac
