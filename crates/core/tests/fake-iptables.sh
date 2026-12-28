#!/bin/sh
# Stands in for iptables, iptables-save and iptables-restore. The INPUT chain of the filter table is a file.
f="$FAKE/fw"; [ -f "$f" ] || : > "$f"
[ -f "$FAKE/fwpolicy" ] || echo ACCEPT > "$FAKE/fwpolicy"
case "$(basename "$0")" in
  iptables-save) printf '*filter\n:INPUT %s [0:0]\n' "$(cat "$FAKE/fwpolicy")"; sed 's/^/-A INPUT /' "$f"; echo COMMIT
    # Another program writes just after this was read.
    if [ -f "$FAKE/late" ]; then cat "$FAKE/late" "$f" > "$FAKE/new"; mv "$FAKE/new" "$f"; rm "$FAKE/late"; fi; exit ;;
  iptables-restore)
    if [ -f "$FAKE/broken" ]; then echo "restore refused" >&2; exit 1; fi
    cat > "$FAKE/in"; sed -n 's/^-A INPUT //p' "$FAKE/in" > "$f"; sed -n 's/^:INPUT \([A-Z]*\).*/\1/p' "$FAKE/in" > "$FAKE/fwpolicy"; exit ;;
esac
shift 2 # -t filter
case "$*" in *9999*) echo "iptables: refused" >&2; exit 1 ;; esac
case "$1" in
  -A) shift 2; echo "$*" >> "$f" ;;
  -D) sed -i "$3d" "$f" ;;
  -P) echo "$3" > "$FAKE/fwpolicy" ;;
esac
