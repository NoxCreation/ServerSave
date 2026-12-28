# How full the disks are, only reading. Every line is a word and values in base64. $proc comes from the caller.
trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin"; LC_ALL=C; export PATH LC_ALL
has() { command -v "$1" >/dev/null 2>&1; }
b64() { base64 | tr -d '\n'; }
lim() { s=$1; shift; if has timeout; then timeout -k 2 "$s" "$@"; else "$@"; fi; }
say() { printf '%s %s\n' "$1" "$(printf %s "$2" | b64)"; }
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
if [ "$(id -u)" = 0 ]; then echo 'root -'; fi
# Only the disks of the server itself: a network folder that hangs would hang this too.
say disks "$(lim 10 df -lPTk 2>/dev/null)"
say inodes "$(lim 10 df -lPTi 2>/dev/null)"

# A deleted file takes its space until the program that has it open closes it.
lim 15 find "$proc"/[0-9]*/fd -maxdepth 1 -lname '/* (deleted)' ! -lname '/memfd:*' ! -lname '/dev/*' ! -lname '/SYSV*' ! -lname '/\[*' > "$w/fd" 2>/dev/null
xargs -r stat -L -c '%d:%i %b %n %F' < "$w/fd" 2>/dev/null | awk '$4 == "regular" && $2 >= 2048 && !($1 in seen) { seen[$1] = 1; print $2, $3 }' | sort -rn | head -n 30 |
while read -r blocks fd; do
  p=${fd%/fd/*}
  printf 'gone %s %s %s %s\n' "$blocks" "${p##*/}" "$(head -c 200 "$p/comm" 2>/dev/null | b64)" "$(readlink "$fd" 2>/dev/null | b64)"
done

if ! has docker; then exit 0; fi
if lim 25 docker system df --format '{{json .}}' > "$w/df" 2> "$w/err"; then say docker "$(cat "$w/df")"; else say failed "$(cat "$w/err")"; fi
exit 0
