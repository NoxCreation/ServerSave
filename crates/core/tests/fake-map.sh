#!/bin/sh
# Stands in for what the map asks a server, by the name it is called with. $FAKE is its folder.
echo "$(basename "$0") $*" >> "$FAKE/calls"
box() { # NAME IMAGE STATE PID BINDINGS IP SERVICE
  printf '{"id":"%s0000000000000000","name":"/%s","image":"%s","state":"%s","pid":%s,"mode":"shop_net","bindings":%s,"ports":%s,"networks":{"shop_net":{"IPAddress":"%s"}},"project":"shop","service":"%s"}\n' \
    "$1" "$1" "$2" "$3" "$4" "$5" "$5" "$6" "$7"
}
case "$(basename "$0")" in
id) echo 0 ;;
ip) echo "2: eth0    inet 203.0.113.9/24 brd x scope global eth0" ;;
ss)
  case "$*" in
    -Hltnp) cat "$FAKE/listen" ;;
    -Hlxp) if [ -f "$FAKE/mute" ]; then exit 1; fi ;;
    *) if [ -f "$FAKE/mute" ]; then exit 1; fi
      echo '0 0 127.0.0.1:50000 127.0.0.1:5432 users:(("node",pid=30,fd=20))' ;;
  esac ;;
docker)
  if [ -f "$FAKE/dead" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
  case "$*" in
    "ps --all --quiet --no-trunc") echo api; echo sql; echo old; if [ -f "$FAKE/partial" ]; then echo lost; fi ;;
    "inspect --type container --format "*)
      # What a careless reading would bring.
      case "$5" in *Env*|"{{json .}}"*) echo 'PASSWORD=hunter2' ;; esac
      box api shop/api:1 running 40 '{"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}]}' 172.18.0.2 api
      box sql mysql:8 running 41 '{"3306/tcp":[{"HostIp":"0.0.0.0","HostPort":"3306"}]}' 172.18.0.3 db
      box old shop/old:1 exited 0 '{"4000/tcp":[{"HostIp":"127.0.0.1","HostPort":"4000"}]}' '' old ;;
    # One with an nginx that cannot be read, as in an image without a shell.
    ps*) if [ -f "$FAKE/edge" ]; then echo "edge nginx:distroless"; fi ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
  esac ;;
getent) case "$2" in
    shop.dev|vps.dev) echo "203.0.113.9 STREAM $2" ;;
    away.dev) echo "198.51.100.7 STREAM" ;;
    *) exit 2 ;;
  esac ;;
curl) case "$*" in *old.dev*) printf 502 ;; *gone.dev*) echo "curl: (7) Failed to connect" >&2; printf 000; exit 7 ;; *) printf 200 ;; esac ;;
esac
