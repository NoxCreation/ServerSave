# Whether another mount is on the way from the folder $2 to $1, which is inside it. With $3, also when there is
# one inside $1. A mount of the same disk looks like any other folder, so only this list tells it apart. When
# the list cannot be read the answer is yes. $proc comes from the caller.
mounted() {
  P=$1 B=$2 I=$3 awk '
    BEGIN { p = ENVIRON["P"] "/"; b = ENVIRON["B"] "/" }
    { t = ""; r = $5
      while (match(r, /\\[0-7][0-7][0-7]/)) {
        t = t substr(r, 1, RSTART - 1) sprintf("%c", substr(r, RSTART + 1, 1) * 64 + substr(r, RSTART + 2, 1) * 8 + substr(r, RSTART + 3, 1))
        r = substr(r, RSTART + 4)
      }
      t = t r "/"; n++
      if (t == "//" || index(b, t) == 1) next
      if (index(p, t) == 1 || ENVIRON["I"] != "" && index(t, p) == 1) f = 1 }
    END { exit (n && !f) ? 3 : 1 }' "$proc/self/mountinfo" 2>/dev/null
  [ $? -ne 3 ]
}
