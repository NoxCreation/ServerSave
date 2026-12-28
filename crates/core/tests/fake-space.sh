#!/bin/sh
# Stands in for the programs that a cleaning uses, by the name it is called with. $FAKE is its folder. They
# speak Spanish unless they are asked not to, as on a server in that language.
me=$(basename "$0"); echo "$me $*" >> "$FAKE/calls"
use() { cat "$FAKE/used" 2>/dev/null || echo 500000; }
less() { echo $(($(use)-$1)) > "$FAKE/used"; }
en() { [ "$LC_ALL" = C ]; }
list() {
  if en; then r=Removing; else r=Eliminando; fi
  if [ -s "$1" ]; then echo "Dependencies resolved."; echo "$r:"; cat "$1"; echo; echo "Transaction Summary"; else echo "Nothing to do."; fi
}
case "$me" in
id) echo 0 ;;
# The one of Git for Windows does not know how to refuse links.
dd) case "$*" in "if=/dev/null of=./"*" oflag=nofollow conv=nocreat") /usr/bin/dd if=/dev/null of="${2#of=}" conv=nocreat ;; *) exit 64 ;; esac ;;
uname) echo 5.14.0-3.el9.x86_64 ;;
df)
  echo "Filesystem Type 1024-blocks Used Available Capacity Mounted on"
  case "$*" in *i*) echo "/dev/sda1 ext4 1000 970 30 97% /"; exit ;; esac
  if [ "$1" = -Pk ]; then echo "/dev/sda1 1000000 $(use) $((1000000-$(use))) 50% /"; exit; fi
  echo "tmpfs tmpfs 10 1 9 1% /run"; echo "/dev/sda1 ext4 1000000 $(use) $((1000000-$(use))) 50% /" ;;
dnf)
  case "$*" in
    "clean all") rm -rf "$FAKE"/vps/var/cache/dnf/*; less 100 ;;
    *--assumeno*autoremove) list "$FAKE/unused"; exit 1 ;;
    *--assumeno*remove*) if [ -f "$FAKE/greedy" ]; then list "$FAKE/greedy"; else list "$FAKE/kernels.table"; fi; exit 1 ;;
    "-y --disablerepo=* autoremove") : > "$FAKE/unused"; less 2048; echo "Complete!" ;;
    "-y --disablerepo=* remove "*) if [ -f "$FAKE/broken" ]; then echo "Error: Transaction failed" >&2; exit 1; fi; less 4096; echo "Complete!" ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
  esac ;;
rpm) for v in 1 2 3; do echo "kernel-core 5.14.0-$v.el9.x86_64 $v 1000"; echo "kernel-tools 5.14.0-$v.el9.x86_64 $v 9"; done ;;
apt-get)
  case "$*" in
    "-s autoremove")
      if en; then echo "0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded."; else echo "0 actualizados, 0 nuevos se instalarán, 1 para eliminar y 0 no actualizados."; fi
      echo "Remv libold [1.0]" ;;
    clean) rm -rf "$FAKE"/vps/var/cache/apt/* ;;
    "-y "*autoremove) less 512 ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
  esac ;;
dpkg-query) echo "libold 512" ;;
journalctl) rm -f "$FAKE"/vps/var/log/journal/m/*@*.journal; less 1000 ;;
runuser) if [ "$1 $3" != "-u --" ]; then exit 64; fi; echo "as $2" >> "$FAKE/calls"; shift 3; exec "$@" ;;
docker)
  if [ -f "$FAKE/dead" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
  case "$*" in
    "info --format {{.DockerRootDir}}") echo "$FAKE/vps/var/lib/docker" ;;
    "system df --format {{json .}}") echo '{"Type":"Images","TotalCount":"3","Size":"900MB","Reclaimable":"400MB (44%)"}'; echo '{"Type":"Build Cache","TotalCount":"9","Size":"200MB","Reclaimable":"200MB"}' ;;
    "ps --all --quiet"|"ps --all --quiet --no-trunc") echo c1 ;;
    "inspect --type container --format {{.Image}} c1") echo sha256:used ;;
    "inspect --type container --format {{range .Mounts}}"*) printf '%s\0' "$FAKE/vps/tmp/volume" "$FAKE/vps/tmp/two
lines/data" ;;
    "images --no-trunc --format "*) cat "$FAKE/images" 2>/dev/null || { echo 'sha256:used|shop|2|500MB'; echo 'sha256:old|shop|1|400MB'; } ;;
    # What a tag means right before it is deleted.
    "image inspect --format {{.Id}} {{len .RepoTags}} "*) cat "$FAKE/tagged" 2>/dev/null || echo "sha256:old 1" ;;
    "image rm "*) less 300 ;;
    "builder prune --all --force") less 200; echo "Total: 200MB" ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
  esac ;;
esac
