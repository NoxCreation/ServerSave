#!/bin/sh
# Imitation of dnf, apt, rpm, systemctl and docker. What it is comes from its own name, and how the server is
# from the files of $FAKE/up: `new` once updated, `hang`, `fail-*`, `dead` with the services that do not run.
me=$(basename "$0"); u=$FAKE/up
echo "$me $*" >> "$u/calls"
is() { [ -e "$u/$1" ]; }
plan() {
  if is new; then echo "Dependencies resolved."; echo "Nothing to do."; return; fi
  echo "Last metadata expiration check: 0:00:01 ago on $(cat "$u/clock" 2>/dev/null)."
  echo "Dependencies resolved."; echo "====="
  echo "Upgrading:"; echo " nginx   x86_64 2:1.28.0-1.el9   appstream  1 M"
  if is network; then echo " firewalld noarch 1.3.4-9.el9 baseos 400 k"; fi
  if is more; then echo " openssl-libs x86_64 1:3.5.10-1.el9 baseos 2 M"; fi
  echo "Removing:"; echo " old-thing x86_64 1.0-1.el9 @appstream 1 k"
  echo; echo "Transaction Summary"; echo "Total download size: 3 M"
}
# The image of the container, the one that the file names now, and what each name points to.
image=$(cat "$u/image" 2>/dev/null || echo ghcr.io/me/shop:1); wants=$(cat "$u/wants" 2>/dev/null || echo "$image")
points() { if [ "$1" = "$image" ]; then echo "$u/tag"; else echo "$u/tag-other"; fi; }
case $me in
df) printf 'Filesystem 1M-blocks Used Available Use Mounted\nx 99999 1 %s 1%% /\n' "$(cat "$u/free" 2>/dev/null || echo 50000)";;
apt-mark) if [ "$1" = showauto ]; then echo libssl3; else cat > /dev/null; fi;;
setsid) exec "$@";;
# The one of Windows sometimes does not notice that its program ended.
timeout) while :; do case $1 in -k) shift 2;; -*) shift;; *) shift; break;; esac; done; exec "$@";;
sshd) if is bad-ssh; then echo "/etc/ssh/sshd_config line 3: Bad configuration option"; exit 255; fi;;
needs-restarting) if is blind; then exit 3; fi; case $1 in
  -r) if is new; then echo "Core libraries or services have been updated since boot-up:"; echo "  * glibc"; exit 1; fi;;
  -s) if is new; then echo crond.service; fi;;
  esac;;
rpm) case "$*" in
  *INSTALLTIME*) printf '1700000000\n1766000000\n';;
  -qa*) printf 'nginx.x86_64 2:1.26.0-1.el9\nopenssl-libs.x86_64 1:3.0.7-27.el9\n';;
  esac;;
dnf) case "$*" in
  *check-update*)
    if is silent; then exit 124; fi
    if is offline; then echo "Error: Failed to download metadata for repo 'baseos'" >&2; exit 1; fi
    if is new; then exit 0; fi
    printf '\nnginx.x86_64    2:1.28.0-1.el9   appstream\nopenssl-libs.x86_64  1:3.5.10-1.el9 baseos\n'; exit 100;;
  *updateinfo*) if is blind; then exit 1; fi; echo "ALSA-2026:1 Important/Sec. openssl-libs-1:3.5.10-1.el9.x86_64";;
  *--assumeno*) if is locked; then exit 124; fi; plan; if is new; then exit 0; fi; echo "Operation aborted." >&2; exit 1;;
  *--downloadonly*) if is fail-fetch; then echo "Curl error (28): Timeout was reached"; exit 1; fi; echo "Downloading Packages"; if is late; then : > "$u/more"; fi;;
  *)
    if is refuses; then echo "Error: Unable to find a match"; exit 1; fi
    echo "Running transaction"
    n=0; while is hang && [ $n -lt 18000 ]; do n=$((n+1)); sleep 0.2; done
    if is fail-apply; then echo "Error: Transaction failed"; exit 1; fi
    : > "$u/new"
    if is kills-nginx; then echo nginx.service > "$u/dead"; fi
    if is kills-shop; then : > "$u/stopped"; fi
    echo "Complete!";;
  esac;;
apt-get) case "$*" in
  -s*) echo "Inst libssl3 [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.21 Ubuntu:22.04/jammy-security [amd64])"; echo "Conf libssl3 (3.0.2 x [amd64])";;
  *--print-uris*) echo "'http://x/libssl3.deb' libssl3.deb 1905110 SHA256:aa";;
  *--no-download*) if is missing; then echo "E: Unable to fetch some archives" >&2; exit 100; fi
    if is cut; then echo "Unpacking libssl3 (3.0.2-0ubuntu1.21) ..."; echo "E: Sub-process /usr/bin/dpkg returned an error code (1)" >&2; exit 100; fi
    echo "asked with $DEBIAN_FRONTEND";;
  *) echo "asked with $DEBIAN_FRONTEND";;
  esac;;
apt-config) echo 'APT::Periodic::Unattended-Upgrade "1";';;
dpkg) if is half; then echo "The following packages are only half configured:"; echo " libssl3"; fi;;
systemctl) case $1 in
  is-active) for a in "$@"; do last=$a; done; ! grep -Fxq -- "$last" "$u/dead" 2>/dev/null;;
  is-enabled) case "$*" in *dnf-automatic*) exit 1;; esac;;
  list-units) is blind || printf '%s loaded active running x\n' nginx.service sshd.service docker.service;;
  esac;;
docker)
  running=$(cat "$u/running" 2>/dev/null || echo sha256:old)
  case "$*" in
  version*) echo 29.1.0;;
  info*) echo false;;
  "ps --format"*) if is blind; then exit 1; fi; if ! is stopped; then echo shop; fi; echo hand;;
  ps*) echo c1; echo c2;;
  "inspect --format {{.HostConfig"*) case "$*" in *c1) echo "no /shop";; *) echo "always /hand";; esac;;
  "inspect --format {{.Id}} {{.Image}}"*) echo "c1 $running";;
  "inspect --format {{.Image}}"*) echo "$running";;
  "inspect --format {{.State"*)
    if [ "$running" != sha256:old ] && is sick; then echo "running:0:unhealthy"
    elif [ "$running" = sha256:new ] && is falls; then echo "exited:0:"
    else echo "running:0:healthy"; fi;;
  "inspect --format {{json .Mounts}}"*) cat "$u/mounts" 2>/dev/null || echo '[{"Type":"volume","Name":"shop_data","Destination":"/data"}]';;
  inspect*)
    e=; if is database; then e=PG_MAJOR=16,; fi
    printf '"/shop" "%s" "%s" "running" "shop" "web" "%s" "%s/compose.yml" "" "h1" "False" %s\n' "$running" "$image" "$u/shop" "$u/shop" "$e"
    printf '"/hand" "sha256:hand" "postgres:16" "running" "" "" "" "" "" "" "" PG_MAJOR=16,\n';;
  "image inspect --format {{json"*) for a in "$@"; do i=$a; done; printf '"%s" ["x@%s"] "linux" "amd64" "2026-01-02T03:04:05Z"\n' "$i" "$i";;
  "image inspect --format {{range"*)
    echo "SECRET=hunter2"
    for i in "$@"; do :; done; if [ -e "$u/env-${i#sha256:}" ]; then cat "$u/env-${i#sha256:}"; exit 0; fi
    if is database; then case "$*" in *new) if is major; then echo PG_MAJOR=17; else echo PG_MAJOR=16; fi;; *) echo PG_MAJOR=16;; esac; fi;;
  "image inspect --format {{.Id}}"*)
    for i in "$@"; do :; done
    cat "$(points "$i")" 2>/dev/null || { [ "$i" = "$image" ] && echo sha256:old; };;
  "image inspect"*) :;;
  "tag "*) case $3 in serversave/*) ;; *) echo "$2" > "$(points "$3")";; esac;;
  "buildx version") :;;
  "buildx imagetools"*) case "$*" in
    *shop:1) echo '{"digest":"sha256:new"}';;
    *) echo "toomanyrequests: You have reached your pull rate limit" >&2; exit 1;;
    esac;;
  "compose version"*) if is no-compose; then exit 1; fi; echo v2;;
  *"up --help") echo "      --pull string";;
  *"config --services")
    if is bad-env; then echo "failed to read $u/shop/.env: line 2: unexpected character \" \" in variable name \"DB PASSWORD=hunter2\"" >&2; exit 1; fi
    if is bad-value; then printf 'invalid interpolation format for services.web.environment.DB_PASS.\nYou may need to escape any $ with another $.\nhunter2$x\n' >&2; exit 1; fi
    if is profile && [ "$COMPOSE_PROFILES" != extra ]; then echo other; else echo web; fi;;
  *"config --profiles") echo extra;;
  *"config --format json") cat "$u/config" 2>/dev/null || echo '{"services":{"web":{"image":"'"$wants"'","environment":{"P":"hunter2"},"volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop_data"}}}';;
  *"config --hash"*) if ! is blind; then echo "web h2"; fi;;
  *" pull "*) if is fail-pull; then echo "net/http: TLS handshake timeout" >&2; echo 'bad line "PASS hunter2" and TOKEN=hunter2' >&2; exit 18; fi
    cat "$u/next" 2>/dev/null > "$(points "$wants")" || echo sha256:new > "$(points "$wants")"
    if is meanwhile; then echo sha256:other > "$u/running"; fi;;
  *" up "*) if is fail-up; then echo "Bind for 0.0.0.0:80 failed: port is already allocated" >&2; echo "PASS=hunter2" >&2; exit 1; fi
    if [ "$wants" != "$image" ]; then mv "$u/tag-other" "$u/tag"; echo "$wants" > "$u/image"; fi; cp "$u/tag" "$u/running";;
  *" logs "*) echo "web-1 | could not open its data";;
  *" ps "*) echo c1;;
  esac;;
esac
