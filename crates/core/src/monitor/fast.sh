# Counters of the kernel, containers and logs of nginx, once a second. It only reads, and takes no input.
LC_ALL=C; export LC_ALL
hz=$(getconf CLK_TCK 2>/dev/null) || hz=100
page=$(getconf PAGESIZE 2>/dev/null) || page=4096
# The lightest one, when there are several.
run=awk; command -v mawk >/dev/null 2>&1 && run=mawk
exec $run -v hz="$hz" -v page="$page" '
function all(tag, file, want,   l, n) {
  n = 0
  while ((getline l < file) > 0) { n++; if ((want == "" || l ~ want) && l !~ / (ram|loop|sr|fd|zram)[0-9]+ /) print tag, l }
  close(file)
  if (!n) print "!", tag
}
function one(file,   l) { l = ""; if ((getline l < file) <= 0) l = ""; close(file); return l }
function dash(v) { return v == "" ? "-" : v }
function clean(s) { gsub(/[\001-\037\177]/, " ", s); return s }

# Adds up the traffic of a network namespace. `cards` gets the names of its interfaces.
function traffic(file,   l, a, v, n) {
  cards = ""; rx = 0; tx = 0; n = 0
  while ((getline l < file) > 0) {
    a = index(l, ":")
    if (!a) continue
    n++; cards = cards substr(l, 1, a)
    if (substr(l, 1, a) ~ /^ *lo:/) continue
    split(substr(l, a + 1), v, " "); rx += v[1]; tx += v[9]
  }
  close(file)
  return n
}

function processes(   i, p, f, l, x, v, name, now, k, threads, asleep, zombie, run) {
  turn++
  for (i = 1; i <= np; i++) {
    p = pid[i]; f = "/proc/" p "/stat"
    if ((getline l < f) <= 0) { close(f); continue }
    seen[p] = turn
    # Most of them sleep, and their line does not change at all.
    if (l == line[p]) close(f)
    else {
      line[p] = l
      # A name can hold spaces, parentheses and even new lines.
      while (l !~ /\) [A-Za-z] -?[0-9]/ && (getline x < f) > 0) l = l " " x
      close(f)
      if (!match(l, /.*\)/)) { delete line[p]; continue }
      k = RLENGTH; name = clean(substr(l, index(l, "(") + 1, k - index(l, "(") - 1))
      split(substr(l, k + 2), v, " ")
      called[p] = name; state[p] = v[1]; many[p] = v[18]
      now = v[20] " " sprintf("%.0f", v[12] + v[13]) " " v[22] " " name
      if (now != last[p]) { last[p] = now; print "P", p, now }
    }
    threads += many[p]
    if (state[p] == "R") run++; else if (state[p] == "D") asleep++; else if (state[p] == "Z") zombie++
  }
  for (p in last) if (seen[p] != turn) {
    print "X", p
    delete last[p]; delete seen[p]; delete called[p]; delete line[p]; delete state[p]; delete many[p]
  }
  print "procs", np, threads + 0, run + 0, asleep + 0, zombie + 0
}

function value(file, key,   l, v, r) {
  r = ""
  while ((getline l < file) > 0) { split(l, v, " "); if (v[1] == key) { r = v[2]; break } }
  close(file)
  return r
}
# Bytes read and written: "8:0 rbytes=1 wbytes=2" in version 2, "8:0 Read 1" in version 1.
function blocks(file, old,   l, v, n, i, r) {
  br = 0; bw = 0
  while ((r = (getline l < file)) > 0) {
    n = split(l, v, " ")
    if (old) { if (v[2] == "Read") br += v[3]; if (v[2] == "Write") bw += v[3]; continue }
    for (i = 2; i <= n; i++) {
      if (v[i] ~ /^rbytes=/) br += substr(v[i], 8)
      if (v[i] ~ /^wbytes=/) bw += substr(v[i], 8)
    }
  }
  close(file)
  # An empty file only means that nothing was read yet.
  if (r < 0) { br = "-"; bw = "-" } else { br = sprintf("%.0f", br); bw = sprintf("%.0f", bw) }
}
function containers(   i, base, id, old, l, first, list, cpu, mem, idle, count, limit, quota, hurt, net) {
  spare = ""
  for (i = 1; i <= nc; i++) {
    base = group[i]; sub(/\/cgroup.procs$/, "", base)
    id = base; sub(/^.*docker[-\/]/, "", id); sub(/\.scope$/, "", id)
    if (length(id) != 64 || id !~ /^[0-9a-f]+$/) continue
    old = base ~ /^memory\//; base = "/sys/fs/cgroup/" base
    list = ""; first = ""
    while ((getline l < (base "/cgroup.procs")) > 0) { if (first == "") first = l; if (length(list) < 2000) list = list " " l }
    close(base "/cgroup.procs")
    if (first == "") continue
    alive[id] = turn
    if (list != inside[id]) { inside[id] = list; print "K", id list }
    if (old) {
      l = base; sub(/cgroup\/memory\//, "cgroup/cpuacct/", l)
      cpu = one(l "/cpuacct.usage"); if (cpu != "") cpu = sprintf("%.0f", cpu / 1000)
      mem = one(base "/memory.usage_in_bytes"); idle = value(base "/memory.stat", "total_inactive_file")
      l = base; sub(/cgroup\/memory\//, "cgroup/blkio/", l); blocks(l "/blkio.throttle.io_service_bytes", 1)
      l = base; sub(/cgroup\/memory\//, "cgroup/pids/", l); count = one(l "/pids.current")
    } else {
      cpu = value(base "/cpu.stat", "usage_usec"); mem = one(base "/memory.current")
      idle = value(base "/memory.stat", "inactive_file"); blocks(base "/io.stat", 0); count = one(base "/pids.current")
    }
    net = "- -"
    if (traffic("/proc/" first "/net/dev")) net = cards == host_cards ? "host host" : sprintf("%.0f %.0f", rx, tx)
    print "C", id, dash(cpu), dash(mem), dash(idle), br, bw, dash(count), net
    if (!(id in told) || turn % 10 == 0) {
      told[id] = 1
      if (old) { limit = one(base "/memory.limit_in_bytes"); hurt = value(base "/memory.oom_control", "oom_kill"); quota = "" }
      else { limit = one(base "/memory.max"); hurt = value(base "/memory.events", "oom_kill"); quota = one(base "/cpu.max") }
      print "M", id, dash(limit), dash(hurt), dash(quota)
    }
    if (called[first] == "nginx") spare = spare " /var/lib/docker/containers/" id "/" id "-json.log"
  }
  for (id in inside) if (alive[id] != turn) { delete inside[id]; delete told[id]; delete alive[id] }
}

function access(l,   c) {
  if (match(l, /" [1-5][0-9][0-9] /)) c = substr(l, RSTART + 2, 1)
  else if (match(l, /"status": ?"?[1-5][0-9][0-9]/)) c = substr(l, RSTART + RLENGTH - 3, 1)
  else c = 0
  hits[c]++
}
function wrong(l) { ne++; bad[ne % 5] = substr(clean(l), 1, 400) }
# What was added to a log since the last time, whole lines only. Its name was checked before.
function added(file, from, size, kind,   at, l, end, cmd, a) {
  at = int(from / 4096) * 4096
  cmd = "dd bs=4096 skip=" int(from / 4096) " count=" (int((size - 1) / 4096) - int(from / 4096) + 1) " if=" file " 2>/dev/null"
  while ((cmd | getline l) > 0) {
    end = at + length(l) + 1
    if (end > size) break
    if (at >= from) {
      if (kind == "docker") {
        a = index(l, "\",\"stream\":\"stderr\"")
        if (!a) access(l)
        else { l = substr(l, 9, a - 9); sub(/\\n$/, "", l); gsub(/\\"/, "\"", l); wrong(l) }
      } else if (kind == "error") wrong(l)
      else access(l)
    }
    at = end
  }
  close(cmd)
  return at > from ? at : from
}
function logs(   i, v, file, kind, size, counted, k, c) {
  for (c = 0; c <= 5; c++) hits[c] = 0
  ne = 0; counted = 0
  for (i = 1; i <= nl; i++) {
    split(entry[i], v, " "); file = v[3]; size = v[2] + 0
    if (file !~ /^[A-Za-z0-9_.\/-]+$/) continue
    kind = file ~ /-json\.log$/ ? "docker" : file ~ /error[^\/]*$/ ? "error" : "access"
    if (kind == "docker" && hosted) continue
    if (kind == "access") hosted = 1
    if (kind != "error") counted++
    if (!(file in inode)) {
      # Nothing from before the first look counts, except the end of the errors.
      place[file] = started ? 0 : kind == "error" ? (size > 4096 ? size - 4096 : 0) : size
      if (kind == "docker") place[file] = size
    } else if (inode[file] != v[1] || size < place[file]) place[file] = 0
    inode[file] = v[1]
    if (size - place[file] > 8388608) { print "! nginx skipped"; place[file] = size }
    if (size > place[file]) place[file] = added(file, place[file], size, kind)
  }
  if (counted) print "A", hits[2], hits[3], hits[4], hits[5], hits[1], hits[0], hosted ? "host" : "container"
  else print "! nginx", nr ? "forbidden" : "no_log"
  if (ne) print "N", ne
  for (k = ne > 5 ? ne - 4 : 1; k <= ne; k++) print started ? "E" : "e", bad[k % 5]
  started = 1
}

BEGIN {
  CONVFMT = OFMT = "%.0f"
  print "H", hz, page
  wait = 0; turn = 0; begun = 0; started = 0; hosted = 0; spare = ""
  look = "read u r </proc/uptime; echo \"T $u\"; cd /proc && printf \"p %s\\n\" [0-9]*; cd /sys/fs/cgroup 2>/dev/null &&" \
    " printf \"c %s\\n\" system.slice/docker-*.scope/cgroup.procs docker/*/cgroup.procs memory/system.slice/docker-*.scope/cgroup.procs memory/docker/*/cgroup.procs;" \
    " for f in /var/log/nginx/*access*.log /var/log/nginx/*error*.log"
  tail = "; do [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; if [ -r \"$f\" ]; then set -- \"$@\" \"$f\"; else echo u; fi; done; [ $# = 0 ] || stat -c \"l %i %s %n\" \"$@\" 2>/dev/null"
  while (1) {
    np = 0; nc = 0; nl = 0; nr = 0; begin = ""
    cmd = (wait > 0 ? "sleep " sprintf("%.2f", wait) " 2>/dev/null || sleep 1; " : "") look spare tail
    while ((cmd | getline l) > 0) {
      k = substr(l, 1, 1); l = substr(l, 3)
      if (k == "p") pid[++np] = l
      else if (k == "c") { if (l !~ /\*/) group[++nc] = l }
      else if (k == "l") entry[++nl] = l
      else if (k == "u") nr++
      else if (k == "T") begin = l
    }
    close(cmd)
    if (begin == "") exit 1
    print "T", begin
    all("stat", "/proc/stat", "^(cpu|ctxt|procs_)")
    all("mem", "/proc/meminfo", "^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SReclaimable|Shmem|SwapTotal|SwapFree|Dirty):")
    all("vm", "/proc/vmstat", "^(pswpin|pswpout|pgmajfault|oom_kill) ")
    all("load", "/proc/loadavg", "")
    all("dev", "/proc/net/dev", ":")
    all("snmp", "/proc/net/snmp", "^Tcp:")
    all("sock", "/proc/net/sockstat", "^TCP:")
    all("disk", "/proc/diskstats", "")
    all("cpu", "/proc/pressure/cpu", "^some"); all("memory", "/proc/pressure/memory", "^some"); all("io", "/proc/pressure/io", "^some")
    all("file", "/proc/sys/fs/file-nr", "")
    l = one("/proc/sys/net/netfilter/nf_conntrack_count")
    if (l != "") print "track", l, one("/proc/sys/net/netfilter/nf_conntrack_max")
    if (turn % 10 == 0) all("route", "/proc/net/route", "\t00000000\t")
    processes()
    traffic("/proc/net/dev"); host_cards = cards
    containers()
    logs()
    l = one("/proc/self/stat")
    if (match(l, /.*\)/)) { split(substr(l, RLENGTH + 2), f, " "); print "S", f[12] + f[13] + f[14] + f[15] }
    split(one("/proc/uptime"), f, " "); done = f[1]
    print "Z", done
    fflush()
    if (turn == 1) begun = begin
    wait = begun + turn - done
    # Late: go on from here instead of running after the lost time.
    if (wait < 0.05) { begun += 0.05 - wait; wait = 0.05 }
  }
}'
