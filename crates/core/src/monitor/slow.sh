# What changes slowly: docker every 5 seconds, disks and services every 10, security every minute and
# certificates every hour. It only reads, and takes no input. Each block ends with "@." and replaces the previous one.
LC_ALL=C; export LC_ALL
PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
has() { command -v "$1" >/dev/null 2>&1; }
if has timeout; then lim() { timeout "$@"; }; else lim() { shift; "$@"; }; fi
now() { date +%s; }
why() { printf '! %s %s\n' "$1" "$(printf %s "$2" | tail -n 1 | tr -d '\r' | cut -c1-300)"; }

host() {
  echo "os $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"')"
  echo "kernel $(uname -r)"
  echo "name $(uname -n)"
  echo "model $(sed -n 's/^model name[^:]*: *//p' /proc/cpuinfo 2>/dev/null | head -n 1)"
  echo "cores $(grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
  echo "zone $(date +%Z)"
  if has systemd-detect-virt; then echo "virt $(systemd-detect-virt 2>/dev/null)"; fi
}

seen=
containers() {
  if ! has docker; then echo '! none'; return; fi
  if ! list=$(lim 8 docker ps -a --no-trunc --format '{{.ID}}|{{.State}}|{{.Status}}|{{.Image}}|{{.Names}}' 2>&1); then why failed "$list"; return; fi
  printf '%s\n' "$list" | sed 's/^/ps /'
  # The details cost more, so they are read when something changed, or each half minute.
  mark=$(printf '%s\n' "$list" | cut -d'|' -f1,2)
  case $list in *second*) mark=;; esac
  if [ -z "$mark" ] || [ "$mark" != "$seen" ] || [ $((n % 6)) = 0 ]; then
    ids=$(printf '%s\n' "$list" | cut -d'|' -f1 | grep -x '[0-9a-f]\{64\}')
    [ -z "$ids" ] || lim 8 docker inspect --type container --format '{{.Id}}|{{.RestartCount}}|{{.State.StartedAt}}|{{.Created}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.Memory}}|{{index .Config.Labels "com.docker.compose.project"}}' $ids 2>/dev/null | sed 's/^/in /'
  fi
  seen=$mark
}
starts() {
  has docker || { echo '! none'; return; }
  t=$(now)
  out=$(lim 8 docker events --since $((t - 3600)) --until "$t" --filter type=container --filter event=start --format '{{.Actor.ID}}' 2>&1) || { why failed "$out"; return; }
  printf '%s\n' "$out" | sort | uniq -c
}

disks() { out=$(lim 5 df -P -T -k 2>/dev/null); if [ -n "$out" ]; then printf '%s\n' "$out"; else echo '! failed'; fi; }
inodes() { out=$(lim 5 df -P -T -i 2>/dev/null); if [ -n "$out" ]; then printf '%s\n' "$out"; else echo '! failed'; fi; }

services() {
  if has systemctl && [ -d /run/systemd/system ]; then
    systemctl show -p Id -p LoadState -p ActiveState -p SubState nginx.service docker.service firewalld.service ufw.service postgresql.service ssh.service sshd.service fail2ban.service crowdsec.service cron.service crond.service 2>/dev/null
    echo
  else echo '! unsupported'; fi
  [ -r /etc/ufw/ufw.conf ] && sed -n 's/^ENABLED=/ufw /p' /etc/ufw/ufw.conf
}
sessions() { if has who; then who; else echo '! unsupported'; fi; }

# Counts attempts by connection, so one that says two things is one attempt.
tally() {
  awk -v from="$1" -v to="$2" -v whole="$3" '
  function top(list, tag,   i, k, best) {
    for (i = 0; i < 5; i++) {
      best = ""
      for (k in list) if (best == "" || list[k] > list[best]) best = k
      if (best == "") return
      print tag, list[best], best
      delete list[best]
    }
  }
  function when(   m) {
    if ($1 ~ /^[0-9][0-9][0-9][0-9]-/) return substr($1, 6, 2) substr($1, 9, 2) substr($1, 12, 8)
    m = (index("JanFebMarAprMayJunJulAugSepOctNovDec", $1) + 2) / 3
    return sprintf("%02d%02d%s", m, $2, $3)
  }
  {
    t = when()
    if (NR == 1) early = from <= to ? t < from : (t < from && t > to)
    if (from <= to ? (t < from || t > to) : (t < from && t > to)) next
    if (!match($0, /sshd[^ ]*\[[0-9]+\]: /)) next
    id = substr($0, RSTART, RLENGTH); said = substr($0, RSTART + RLENGTH); n = 1
    if (said ~ /^message repeated [0-9]+ times: \[ /) { split(said, r, " "); n = r[3]; sub(/^[^[]*\[ /, "", said) }
    c = split(said, w, " "); ip = ""
    for (i = c; i > 1; i--) if (w[i] == "port") { ip = w[i - 1]; break }
    if (ip == "" || ip !~ /^[0-9A-Fa-f.:]+$/) next
    if (said ~ /^Accepted /) { ok++; stamp[ok] = length($1) == 3 ? $1 " " $2 " " $3 : $1; entry[ok] = w[2] " " ip " " w[4]; next }
    if (said ~ /^Failed (password|publickey|keyboard)/) { name = w[4]; if (name == "invalid" && w[5] == "user") name = w[6]; told[id] = 1 }
    else if (said ~ /^(Connection (closed|reset) by|Disconnected from) (authenticating|invalid) user / && !(id in told)) {
      told[id] = 1; name = said; sub(/^[A-Za-z ]* user /, "", name); sub(/ .*/, "", name)
    } else next
    gsub(/[^A-Za-z0-9_.@-]/, "?", name); name = substr(name, 1, 40)
    total += n; ips[ip] += n; users[name] += n
  }
  END {
    print "failed", total + 0, (whole == "part" && !early) ? "part" : "all"
    top(ips, "ip"); top(users, "user")
    print "accepted", ok + 0
    for (i = ok; i > 0 && i > ok - 5; i--) print "in", entry[i] "|" stamp[i]
  }'
}
attempts() {
  t=$(now); a=$(date -d "@$((t - 3600))" +%m%d%H:%M:%S 2>/dev/null) || { echo '! unsupported'; return; }
  b=$(date -d "@$t" +%m%d%H:%M:%S)
  if has journalctl; then
    for f in /var/log/journal/*/system.journal /run/log/journal/*/system.journal; do
      if [ -r "$f" ]; then
        lim 15 journalctl -q --no-pager -o short --since '1 hour ago' -t sshd -t sshd-session 2>/dev/null | tail -n 50000 | tally "$a" "$b" all
        return
      fi
    done
  fi
  for f in /var/log/auth.log /var/log/secure; do
    if [ -r "$f" ]; then
      whole=all; [ "$(wc -c <"$f")" -le 2097152 ] || whole=part
      tail -c 2097152 "$f" | grep -a 'sshd' | tally "$a" "$b" "$whole"
      return
    fi
  done
  if [ -e /var/log/auth.log ] || [ -e /var/log/secure ] || has journalctl; then echo '! forbidden'; else echo '! no_log'; fi
}

upkeep() {
  if [ -f /var/run/reboot-required ]; then
    echo 'reboot yes'
    [ -r /var/run/reboot-required.pkgs ] && sort -u /var/run/reboot-required.pkgs | head -n 8 | sed 's/^/because /'
  elif has dpkg; then echo 'reboot no'; fi
  if has systemctl && [ -d /run/systemd/system ]; then
    echo units
    systemctl --failed --plain --no-legend --no-pager 2>/dev/null | head -n 20 | awk '{ print "unit", $1 }'
  fi
  [ -r /var/lib/update-notifier/updates-available ] && sed -n 's/^\([0-9][0-9]*\) .*security.*/security \1/p; s/^\([0-9][0-9]*\) updates\{0,1\} can be.*/updates \1/p' /var/lib/update-notifier/updates-available
}

# Only the public part of the certificates.
certificates() {
  if ! has openssl; then echo '! none'; return; fi
  for f in /etc/letsencrypt/live/*/fullchain.pem; do
    [ -r "$f" ] || continue
    d=${f%/fullchain.pem}
    echo "file ${d##*/}|$(openssl x509 -noout -enddate -in "$f" 2>/dev/null)"
  done
  out=$(lim 5 openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -enddate -subject 2>/dev/null)
  [ -z "$out" ] || echo "served $(printf '%s\n' "$out" | sed -n 's/^subject.*CN *= *\([^,/]*\).*/\1/p' | head -n 1)|$(printf '%s\n' "$out" | grep notAfter)"
  [ ! -d /etc/letsencrypt/live ] || [ -r /etc/letsencrypt/live ] || echo '! forbidden'
}

block() { echo "@$1"; "$1"; echo '@.' || exit; }
n=0
block host
while :; do
  block containers
  if [ $((n % 2)) = 0 ]; then block disks; block inodes; block services; block sessions; fi
  if [ $((n % 12)) = 0 ]; then block starts; block upkeep; block attempts; fi
  if [ $((n % 720)) = 0 ]; then block certificates; fi
  n=$((n + 1))
  sleep 5
done
