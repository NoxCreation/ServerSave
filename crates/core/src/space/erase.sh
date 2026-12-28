# Deletes or empties the files that arrive in the input, one by one. It goes after START of work.rs and mounts.sh. Each line
# is a call with quoted values, written by the core from its own list. A file goes only if it is still the
# same one, and its folder is reached without any link or mount. It answers how many went, stayed and failed, and the
# blocks of 512 bytes that they had.
LC_ALL=C; export LC_ALL
cat > "$w/list"
gone=0 stayed=0 failed=0 freed=0 at= in=
into() {
  if [ "$1" != "$at" ]; then
    at=$1; in=
    # The dot keeps a line break at the end of the name.
    if cd -P -- "$1" 2>/dev/null && [ "$(pwd -P; echo .)" = "$(printf '%s\n.' "$1")" ] && ! mounted "$1" "$2"; then in=1; else cd /; fi
  fi
  [ -n "$in" ]
}
is() { [ -f "./$1" ] && [ ! -L "./$1" ] && [ "$(stat -c "$2" -- "./$1" 2>/dev/null)" = "$3" ]; }
# erase FOLDER NAME DEVICE:INODE:SIZE:TIME BASE
erase() {
  if ! into "$1" "$4" || ! is "$2" %d:%i:%s:%Y "$3"; then stayed=$((stayed+1)); return; fi
  b=$(stat -c '%h %b' -- "./$2")
  if rm -f -- "./$2" 2>> "$w/err" && [ ! -e "./$2" ]; then
    gone=$((gone+1))
    # One with other names takes its space until the last one goes.
    case $b in '1 '*) freed=$((freed+${b#1 })) ;; esac
  else failed=$((failed+1)); fi
}
# empty FOLDER NAME DEVICE:INODE BASE. The program goes on writing in the same file.
empty() {
  if ! into "$1" "$4" || ! is "$2" '%h:%d:%i' "1:$3"; then stayed=$((stayed+1)); return; fi
  b=$(stat -c %b -- "./$2")
  if dd if=/dev/null of="./$2" oflag=nofollow conv=nocreat 2> "$w/dd"; then
    a=$(stat -c %b -- "./$2"); gone=$((gone+1)); if [ "$b" -gt "$a" ]; then freed=$((freed+b-a)); fi
  else failed=$((failed+1)); cat "$w/dd" >> "$w/err"; fi
}
. "$w/list"
if [ -s "$w/err" ]; then head -n 20 "$w/err" | cut -c1-300 >&2; fi
echo "$gone $stayed $failed $freed"
