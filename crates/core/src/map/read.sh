# Who listens on a server and who talks with whom, only reading. Every line is a word and values in base64,
# and one that fails leaves out nothing else. Containers are asked field by field, so their environment,
# which holds passwords, never leaves the server. $proc comes from the caller.
trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin"; LC_ALL=C; export PATH LC_ALL
has() { command -v "$1" >/dev/null 2>&1; }
b64() { base64 | tr -d '\n'; }
lim() { s=$1; shift; if has timeout; then timeout -k 2 "$s" "$@"; else "$@"; fi; }
say() { printf '%s %s\n' "$1" "$(printf %s "$2" | b64)"; }
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
if [ "$(id -u)" = 0 ]; then echo 'root -'; fi
say own "$({ if has ip; then ip -o addr show | awk '{ sub("/.*", "", $4); print $4 }'; else hostname -I | tr ' ' '\n'; fi; } 2>/dev/null)"

# What was cut or failed is told, because what is missing from a list that is not whole means nothing.
long() { [ "$(wc -l < "$1")" -gt "$2" ]; }

if has ss && lim 8 ss -Hltnp > "$w/listen" 2>/dev/null; then
  say ss "$(head -n 1000 "$w/listen")"
  if long "$w/listen" 1000; then echo 'cut listen'; fi
  if lim 8 ss -Hlxp > "$w/unix" 2>/dev/null; then
    awk '$5 ~ /^\// { print $5, $NF }' "$w/unix" > "$w/sockets"
    say sockets "$(head -n 400 "$w/sockets")"
    if long "$w/sockets" 400; then echo 'cut sockets'; fi
  fi
  awk '{ n = split($4, a, ":"); print a[n] }' "$w/listen" | sort -u > "$w/ports"
  # A connection to a port that listens here comes in. The others go out, which is what tells who uses what.
  if ! lim 8 ss -Htnp state established > "$w/now" 2>/dev/null; then echo 'cut talks'; fi
  awk -v ports="$w/ports" '
    BEGIN { while ((getline p < ports) > 0) l[p] = 1 }
    { n = split($3, a, ":"); if (a[n] in l) print "in", a[n]; else print "out", $4, $5 }' "$w/now" | sort -u > "$w/talks"
  say talks "$(head -n 2000 "$w/talks")"
  if long "$w/talks" 2000; then echo 'cut talks'; fi
  grep -o 'pid=[0-9]*' "$w/listen" | cut -d= -f2 | sort -un | head -n 300 | while read -r p; do
    printf 'proc %s %s %s\n' "$p" "$(head -c 4000 "$proc/$p/cgroup" 2>/dev/null | b64)" "$(readlink "$proc/$p/cwd" 2>/dev/null | b64)"
  done
fi

if ! has docker; then echo 'docker none'; exit 0; fi
if ! lim 10 docker ps --all --quiet --no-trunc > "$w/ids" 2> "$w/err"; then printf 'docker failed %s\n' "$(b64 < "$w/err")"; exit 0; fi
echo 'docker ok'
if [ ! -s "$w/ids" ]; then exit 0; fi
f='{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},"pid":{{json .State.Pid}},"mode":{{json .HostConfig.NetworkMode}},"bindings":{{json .HostConfig.PortBindings}},"ports":{{json .NetworkSettings.Ports}},"networks":{{json .NetworkSettings.Networks}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"service":{{json (index .Config.Labels "com.docker.compose.service")}}}'
# shellcheck disable=SC2046
lim 20 docker inspect --type container --format "$f" $(head -n 200 "$w/ids") > "$w/boxes" 2>/dev/null
if [ "$(wc -l < "$w/boxes")" -ne "$(wc -l < "$w/ids")" ]; then echo 'cut boxes'; fi
while IFS= read -r l; do say box "$l"; done < "$w/boxes"
# Each container has a network of its own, with its own list of connections.
sed -n 's/.*"pid":\([1-9][0-9]*\),"mode":.*/\1/p' "$w/boxes" | while read -r p; do
  if [ -r "$proc/$p/net/tcp" ]; then
    printf 'inside %s %s\n' "$p" "$(cat "$proc/$p/net/tcp" "$proc/$p/net/tcp6" 2>/dev/null | awk '
      $4 == "0A" { split($2, a, ":"); l[a[2]] = 1; print "L", $2 }
      $4 == "01" { n++; from[n] = $2; to[n] = $3 }
      END { for (i = 1; i <= n; i++) { split(from[i], a, ":"); if (!(a[2] in l)) print "C", to[i] } }' | sort -ru | head -n 400 | b64)"
  fi
done
exit 0
