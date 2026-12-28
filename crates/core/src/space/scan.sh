# Looks for what can be cleaned and measures it, changing nothing. It goes after START of work.rs. The caller
# gives $root (empty on a real server), $proc, $want, $days, $changed, $big and $box. Records end with a zero
# byte, because a name can have a line break, and "=word" begins a section.
LC_ALL=C; export LC_ALL
if [ -n "$root" ]; then root=$(cd -P "$root" && pwd -P) || exit 1; fi
out() { printf '=%s\0' "$1"; }
val() { printf '%s %s\0' "$1" "$2"; }
want() { case " $want " in *" $1 "*) return 0 ;; esac; return 1; }
# A folder that is what its name says, with no link on the way.
true_dir() { [ -d "$1" ] && [ "$(cd -P "$1" 2>/dev/null && pwd -P)" = "$1" ]; }
files() { d=$1; shift; if true_dir "$d"; then lim 60 find "$d" -xdev "$@" -type f -printf '%D:%i %b %s %T@ %n %p\0' 2>/dev/null | head -c 20000000; fi; }
# A list that was cut by its time limit is not the whole one: what it does not have may be in use.
whole() { case $1 in 124|137) val unsure time ;; esac; }
size() { if true_dir "$1"; then lim 60 du -xsk "$1" 2>/dev/null | cut -f1; fi; }

out root; printf '%s\0' "$root"
# Mounts of this server, and the folders that other mounts take from its disks, such as those of a container.
out mounts; awk '{ print $3, $4, $5 }' "$proc/self/mountinfo" 2>/dev/null | tr '\n' '\0'
if want temporary; then
  out lent; cat "$proc"/[0-9]*/mountinfo 2>/dev/null | awk '$4 != "/" && !(($3, $4) in s) { s[$3, $4] = 1; print $3, $4, "-" }' | tr '\n' '\0'
fi
if want temporary || want old_logs || want dumps; then
  lim 30 find "$proc"/[0-9]*/fd -mindepth 1 -maxdepth 1 -exec stat -L -c '%F %d:%i' {} + > "$w/open" 2>/dev/null
  c=$?; out unsure; whole $c
  out open; awk '/^regular/ { print $NF }' "$w/open" | sort -u | tr '\n' '\0'
fi
if want temporary; then
  # A folder where somebody works is left alone whole, and so is one with a database, a project or a volume.
  out unsure
  lim 30 find "$proc"/[0-9]*/fd "$proc"/[0-9]*/cwd -maxdepth 1 -type l -printf '%l\0' > "$w/held" 2>/dev/null; whole $?
  lim 60 find "$root/tmp" "$root/var/tmp" -xdev -maxdepth 5 \( -name PG_VERSION -o -name ibdata1 -o -name 'WiredTiger*' -o -name dump.rdb -o -name appendonly.aof -o -name '*.sqlite*' -o -name '*.mdb' -o -name '*.db' -o -name .git \) -print0 >> "$w/held" 2>/dev/null; whole $?
  if has docker; then
    # Also the containers that are stopped, which only Docker knows.
    if ! lim 10 docker ps --all --quiet --no-trunc > "$w/boxes" 2> "$w/err" ||
      ! { [ ! -s "$w/boxes" ] || lim 20 xargs docker inspect --type container --format '{{range .Mounts}}{{printf "%s\x00" .Source}}{{end}}' < "$w/boxes" >> "$w/held" 2> "$w/err"; }; then
      val unsure "docker $(cat "$w/err")"
    fi
  fi
  out held
  { cat "$w/held"
    { cat "$proc"/[0-9]*/maps 2>/dev/null | awk '{ i = index($0, "/"); if (i) print substr($0, i) }'
      awk '$8 ~ /^\// { print $8 }' "$proc/net/unix" 2>/dev/null; } | tr '\n' '\0'
  } | grep -zF /tmp/ | sort -zu
  out temporary; for d in "$root/tmp" "$root/var/tmp"; do files "$d" -mindepth 1 -mtime "+$days" -amin "+$changed" -cmin "+$changed"; done
fi
if want old_logs; then out old_logs; files "$root/var/log" -mtime +7; fi
if want big_logs; then out big_logs; files "$root/var/log" -size "+${big}k"; fi
if want dumps; then out dumps; for d in /var/crash /var/lib/systemd/coredump /var/lib/apport/coredump; do files "$root$d" -mmin +60; done; fi
if want copies; then out copies; for d in /var/backups/serversave /root/nginx-removed; do files "$root$d" -maxdepth 1; done; fi

out values
val now "$(date +%s)"
val running "$(uname -r)"
if has dnf; then m=dnf; elif has apt-get; then m=apt; else m=none; fi
val manager "$m"
if want packages; then
  for c in "$root/var/cache/$m" "$root/var/cache/lib${m}5"; do val packages "$(size "$c")"; done
fi
if want journal && has journalctl && true_dir "$root/var/log/journal"; then
  val journal "$(size "$root/var/log/journal")"
  # Only the closed files can go. The ones that are being written stay.
  val archived "$(find "$root/var/log/journal" -xdev -name '*@*.journal*' -type f -printf '%k\n' 2>/dev/null | awk '{ s += $1 } END { print s + 0 }')"
fi
if want unused; then
  case $m in
  dnf) val unused "$(lim 90 dnf --disablerepo='*' --assumeno autoremove 2>&1)" ;;
  apt) val unused "$(lim 60 apt-get -s autoremove 2>&1)"
    val sizes "$(dpkg-query -W -f '${Package} ${Installed-Size}\n' 2>/dev/null)" ;;
  esac
fi
if want kernels && [ "$m" = dnf ]; then
  val kernels "$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH} %{INSTALLTIME} %{SIZE}\n' 'kernel*' 2>/dev/null)"
fi
if want user_caches; then
  out user_caches
  while IFS=: read -r user _ uid _ _ home _; do
    case $uid in ''|*[!0-9]*) continue ;; esac
    if [ "$uid" != 0 ] && [ "$uid" -lt 1000 ] || [ "$user" = nobody ] || [ "${home#/?}" = "$home" ]; then continue; fi
    home=$(cd -P "$home" 2>/dev/null && pwd -P) || continue
    for c in .npm/_cacache .cache/pip .cache/yarn .cache/composer .cache/go-build .cache/node-gyp; do
      if true_dir "$home/$c" && [ "$(stat -c %u "$home/$c")" = "$uid" ]; then printf '%s %s %s\0' "$(size "$home/$c")" "$user" "$home/$c"; fi
    done
  done < "$root/etc/passwd"
fi
if has docker && { want build_cache || want images || want docker_logs; }; then
  out docker
  if ! lim 10 docker info --format '{{.DockerRootDir}}' > "$w/home" 2> "$w/err"; then val failed "$(cat "$w/err")"; exit 0; fi
  if want build_cache || want images; then
    if lim 30 docker system df --format '{{json .}}' > "$w/df" 2> "$w/err"; then val df "$(cat "$w/df")"; else val failed "$(cat "$w/err")"; fi
  fi
  if want images; then
    # Without knowing for sure which ones are in use, none is offered.
    if lim 10 docker ps --all --quiet --no-trunc > "$w/ids" 2> "$w/err" && { [ ! -s "$w/ids" ] || xargs docker inspect --type container --format '{{.Image}}' < "$w/ids" > "$w/used" 2> "$w/err"; } &&
      lim 20 docker images --no-trunc --format '{{.ID}}|{{.Repository}}|{{.Tag}}|{{.Size}}' > "$w/images" 2> "$w/err"; then
      val used "$(cat "$w/used" 2>/dev/null)"
      val images "$(cat "$w/images")"
    else val failed "$(cat "$w/err")"; fi
  fi
  if want docker_logs; then out docker_logs; files "$(cat "$w/home")/containers" -mindepth 2 -maxdepth 2 -name '*-json.log' -size "+${box}k"; fi
fi
exit 0
