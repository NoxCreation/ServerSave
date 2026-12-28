#!/bin/sh
# Stands in for the tools around SSH in its test, by the name it is called with. sshd is the real one of
# Git for Windows, with a configuration of its own, and `ss` tells the ports that are really open.
me=$(basename "$0"); v="$FAKE/vps"; cfg="$v/etc/ssh/sshd_config"
echo "$me $*" >> "$FAKE/calls"
# The connection of who asked dies here, in the middle of everything.
cut() {
  p=$$; while [ "$p" -gt 1 ] && ! grep -q sshd "/proc/$p/exename"; do p=$(cat "/proc/$p/ppid"); done
  kill -9 "$p"
}
case "$me" in
sshd)
  case "$1" in -t) if [ -f "$FAKE/bad-config" ] && grep -q "Made by ServerSave" "$cfg" "$cfg.d/"*; then echo "$cfg line 1: Bad configuration option: x" >&2; exit 255; fi ;; esac
  exec /usr/bin/sshd "$@" -f "$cfg" ;;
systemctl)
  case "$*" in
    "cat sshd.service") exit 0 ;;
    "is-active --quiet sshd.socket") [ -f "$FAKE/socket" ]; exit ;;
    "reload sshd.service"|"restart sshd.socket")
      if [ -f "$FAKE/cut" ]; then
        rm "$FAKE/cut"; cut
      fi
      kill -HUP "$(cat "$FAKE/sshd.pid")" ;;
    "is-active --quiet sshd.service") [ ! -f "$FAKE/socket" ]; exit ;;
    "is-enabled --quiet sshd.socket") [ -f "$FAKE/socket-enabled" ]; exit ;;
    # They cannot be at once, as in RHEL.
    "restart sshd.service") rm -f "$FAKE/socket" ;;
    "is-active --quiet fail2ban") [ -f "$FAKE/f2b-up" ]; exit ;;
    "enable fail2ban"|"try-restart fail2ban") ;;
    "restart fail2ban") rm -f "$FAKE/f2b-loaded"; : > "$FAKE/f2b-up" ;;
    daemon-reload) ;;
    *) exit 1 ;;
  esac ;;
ss) /c/Windows/System32/netstat.exe -ano -p tcp | tr -d '\r' | awk '$4 == "LISTENING" { print "LISTEN 0 128 " $2 " 0.0.0.0:* users:((\"other\",pid=1,fd=3))" }' ;;
getenforce) cat "$FAKE/selinux" 2>/dev/null || echo Disabled ;;
semanage)
  list() { sed 's/^/ssh_port_t                     tcp      /' "$FAKE/labels" 2>/dev/null; }
  case "$*" in
    "port -l -C") list ;;
    "port -l") printf 'http_port_t                    tcp      80, 443\nunreserved_port_t              tcp      1024-65535\nssh_port_t                     tcp      22\n'; list ;;
    "port -a -t ssh_port_t -p tcp "*) echo "$7" >> "$FAKE/labels" ;;
    "port -d -p tcp "*) sed -i "/^$5\$/d" "$FAKE/labels" ;;
    *) exit 1 ;;
  esac ;;
firewall-cmd)
  f="$FAKE/wall-now"; if [ "$1" = --permanent ]; then f="$FAKE/wall-saved"; shift; fi
  show() { printf '  %s: %s\n' "$1" "$(sed -n "s/^$2=//p" "$f" | tr '\n' ' ')"; }
  case "$1" in
    --state) if [ -f "$FAKE/wall-now" ]; then echo running; else echo "not running"; exit 252; fi ;;
    --get-default-zone) echo public ;;
    --list-all-zones) printf 'public (active)\n  target: default\n  interfaces: eth0\n'; show services service; show ports port; echo '  rich rules: '; sed -n 's/^rich-rule=/\t/p' "$f" ;;
    --zone=public)
      case "$2" in
        --query-*) grep -qxF -- "${2#--query-}" "$f" ;;
        --add-*) if [ -f "$FAKE/wall-refuses" ]; then echo "Error: COMMAND_FAILED" >&2; exit 13; fi; echo "${2#--add-}" >> "$f" ;;
        --remove-*) grep -vxF -- "${2#--remove-}" "$f" > "$f.new"; mv "$f.new" "$f" ;;
      esac ;;
  esac ;;
getent) printf 'root:x:0:0:root:%s/home:/bin/bash\nnobody:x:99:99:x:/nowhere:/sbin/nologin\nweb:x:33:33:x:%s/web:/sbin/nologin\n' "$FAKE" "$FAKE" ;;
chown|restorecon) ;;
id) case "$2" in web) echo 33 ;; *) echo 0 ;; esac ;;
setpriv) shift 3; if [ -f "$FAKE/no-writes" ] && [ "$1" = sh ]; then echo "Permission denied" >&2; exit 1; fi; exec "$@" ;;
# Only in the tests where the answer to "keep it" is lost.
rm)
  /usr/bin/rm "$@"; a=$?
  case "$*" in "-rf "*/.serversave-firewall) if [ -f "$FAKE/mute" ]; then
    all=$(cat "$FAKE/mute"); /usr/bin/rm "$FAKE/mute"; if [ -n "$all" ]; then kill "$(cat "$FAKE/sshd.pid")"; fi; cut; fi ;; esac
  exit $a ;;
mkdir)
  /usr/bin/mkdir "$@" || exit
  case "$1" in */decided) if [ -f "$FAKE/late" ]; then /usr/bin/rm "$FAKE/late"; d=${1%/decided}; sh "$d/back" "$d"; cut; fi ;; esac ;;
last) printf 'ana      pts/0        192.0.2.9        Fri Dec 26 09:00:01 2025 - Fri Dec 26 09:30:01 2025  (00:30)\n' ;;
dnf) case "$*" in *fail2ban*) if [ -f "$FAKE/refuse-dnf" ]; then echo "Error: no space left"; exit 1; fi; cp "$FAKE/bin/getent" "$FAKE/bin/fail2ban-client"; mkdir -p "$v/etc/fail2ban/action.d" "$v/etc/fail2ban/jail.d"; : > "$v/etc/fail2ban/action.d/firewallcmd-rich-rules.conf" ;; esac; echo Complete ;;
fail2ban-client)
  own="$v/etc/fail2ban/jail.d/zz-serversave.local"; loaded="$FAKE/f2b-loaded"
  get() { sed -n "s/^$1 = //p" "$loaded" 2>/dev/null; }
  if [ "$1" = -t ]; then if [ -f "$FAKE/f2b-refuses" ]; then echo "ERROR Failed during configuration" >&2; exit 255; fi; echo "OK: configuration test is successful"; exit; fi
  if [ "$1" = --version ]; then echo "Fail2Ban v1.0.2"; exit; fi
  [ -f "$FAKE/f2b-up" ] || exit 255
  if [ ! -f "$loaded" ]; then cp "$own" "$loaded" 2>/dev/null; fi
  on() { [ "$(get enabled)" = true ]; }
  case "$*" in
    ping) echo "Server replied: pong" ;;
    reload) if [ -f "$own" ]; then cp "$own" "$loaded"; else rm -f "$loaded"; fi ;;
    status) if on; then printf 'Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n'; else printf 'Status\n|- Number of jail:\t0\n`- Jail list:\t\n'; fi ;;
    "status sshd") on || exit 255; printf 'Status for the jail: sshd\n|- Filter\n|  `- Total failed:\t3\n`- Actions\n   |- Currently banned:\t%s\n   |- Total banned:\t4\n   `- Banned IP list:\t%s\n' "$(wc -l < "$FAKE/banned" 2>/dev/null || echo 0)" "$(tr '\n' ' ' < "$FAKE/banned" 2>/dev/null)" ;;
    "get sshd ignoreip") echo "These IP addresses/networks are ignored:"; get ignoreip | tr ' ' '\n' | sed 's/^/|- /' ;;
    "get sshd actions") echo "The jail sshd has the following actions:"; get banaction ;;
    "get sshd "*) get "$3" ;;
    "set sshd banip "*) echo "$4" >> "$FAKE/banned" ;;
    "set sshd unbanip "*) sed -i "/^$4\$/d" "$FAKE/banned" ;;
    *) exit 1 ;;
  esac ;;
esac
