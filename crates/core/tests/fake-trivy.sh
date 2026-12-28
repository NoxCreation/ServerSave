#!/bin/sh
# Imitation of dnf, apt, rpm, dpkg, docker, curl and Trivy. What it is comes from its own name, and how the
# server is from the files of $FAKE/up: `hang`, `other-key`, `fail-*`, `result` with what the next scan finds.
me=$(basename "$0"); u=$FAKE/up; prog=$FAKE/usr/trivy
echo "$me $*" >> "$u/calls"
is() { [ -e "$u/$1" ]; }
hang() { n=0; while is hang && [ $n -lt 3000 ]; do n=$((n+1)); sleep 0.2; done; }
put() { hang; if is fail-install; then echo "Error: GPG check FAILED"; exit 1; fi; cp "$FAKE/bin/trivy-program" "$prog"; echo "Complete!"; }
case $me in
setsid) exec "$@";;
# The one of Windows sometimes does not notice that its program ended.
timeout) while :; do case $1 in -k) shift 2;; -*) shift;; *) shift; break;; esac; done; exec "$@";;
uname) if is odd-machine; then echo riscv64; else echo x86_64; fi;;
curl)
  if is no-network; then echo "curl: (6) Could not resolve host" >&2; exit 6; fi
  while [ $# -gt 1 ]; do if [ "$1" = -o ]; then f=$2; fi; shift; done
  if is other-key; then echo "SOMEBODY ELSE" > "$f"; else echo "OFFICIAL KEY" > "$f"; fi;;
sha256sum)
  t=$(mktemp); cat > "$t"
  if grep -q '^OFFICIAL KEY$' "$t"; then echo "067f4782e5f2a736710c5256a9695c3ccb4731727a6118da8d8f532be97ecb39  -"; else /usr/bin/sha256sum < "$t"; fi
  rm -f "$t";;
dnf|apt-get) case "$*" in
  *install*) put;;
  *purge*) rm -f "$prog";;
  esac;;
rpm) case "$*" in
  -qf*) if is copied; then echo "file $prog is not owned by any package"; exit 1; fi; cat "$u/version" 2>/dev/null || printf 0.77.0;;
  "-e trivy") if is fail-remove; then echo "error: Failed dependencies"; exit 1; fi; rm -f "$prog";;
  esac;;
dpkg) [ -e "$prog" ];;
dpkg-query) printf 0.77.0;;
docker)
  if is no-docker; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
  case "$*" in
  "ps "*) if ! is empty; then echo c1; echo c2; echo c3; fi;;
  inspect*) printf '/web shop/web:1 yes sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n/web2 shop/web:1 yes sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n/db postgres:16 no sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n';;
  "images "*) printf 'postgres:16\nshop/web:1\n<none>:<none>\n';;
  "image inspect"*) case "$*" in *gone*) exit 1;; esac; echo sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;;
  esac;;
trivy)
  while [ $# -gt 0 ]; do case $1 in
    -o) out=$2;; --cache-dir) cache=$2;; --download-db-only) db=1;;
    bbbbbbbbbbbbbbbbbbbb) if is fail-db-image; then echo "2026-12-27T15:56:31Z	FATAL	unable to find the specified image"; exit 1; fi;;
    esac; shift; done
  if [ -n "$db" ]; then
    if is no-network; then echo "FATAL failed to download vulnerability DB"; exit 1; fi
    mkdir -p "$cache/db"; echo x > "$cache/db/trivy.db"
    echo '{"Version":2,"NextUpdate":"2026-12-28T00:00:00Z","UpdatedAt":"2026-12-27T06:00:00Z"}' > "$cache/db/metadata.json"
    exit 0
  fi
  : > "$u/scanning"; hang
  echo "INFO Detecting vulnerabilities..."
  if is slow; then echo "FATAL context deadline exceeded"; exit 1; fi
  if is out-of-memory; then exit 137; fi
  cat "$u/result" > "$out";;
esac
