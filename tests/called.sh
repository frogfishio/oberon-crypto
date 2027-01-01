#!/bin/sh
# called.sh SRC : every procedure that a public module in the folder SRC of the library exports is called by a test program that looks at results. That a
# procedure only hands its call on is no reason to leave it out: it can hand on to the wrong one. Run it in the folder of the library.
set -eu
export LC_ALL=C
[ -d "$1" ] && [ -d tests ] || { echo "no folder $1, or no folder tests"; exit 1; }
to=$(mktemp -d "${TMPDIR:-/tmp}/called.XXXXXX"); trap 'rm -rf "$to"' EXIT
(cd "$1" && find . -name '*.ob' ! -path '*/Internal/*' | xargs awk '/^PROCEDURE +[A-Za-z0-9]+\*/ { m = FILENAME; sub(/^\.\//, "", m); sub(/\.ob$/, "", m); gsub(/\//, ".", m); p = $2; sub(/\*.*/, "", p); print m "." p }') | sort >"$to/src"
find tests -name '*.ob' ! -path 'tests/host/*' ! -path 'tests/tools/*' ! -path '*constant-time*' ! -path 'tests/stack/*' -exec grep -l IMPORT {} + | sort | xargs awk '
  FNR == 1 { deep = 0; head = ""; done = 0; for (a in of) delete of[a] }
  { line = ""; text = $0; quoted = 0
    while (text != "") {
      two = substr(text, 1, 2); c = substr(text, 1, 1)
      if (!quoted && two == "(*") { deep++; text = substr(text, 3); continue }
      if (deep) { if (two == "*)") { deep--; text = substr(text, 3) } else text = substr(text, 2); continue }
      if (c == "\"") quoted = !quoted; else if (!quoted) line = line c
      text = substr(text, 2)
    }
    if (!done) {
      head = head " " line
      if (match(head, /IMPORT [^;]*;/)) {
        many = split(substr(head, RSTART + 7, RLENGTH - 8), part, /,/); done = 1
        for (i = 1; i <= many; i++) { n = split(part[i], two2, /:=/); gsub(/ /, "", two2[1]); gsub(/ /, "", two2[2]); last = two2[1]; sub(/.*\./, "", last); of[last] = n == 1 ? two2[1] : two2[2] }
      }
      next
    }
    while (match(line, /[A-Za-z][A-Za-z0-9_.]*\.[A-Za-z][A-Za-z0-9_]*/)) {
      name = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH); a = name; sub(/\..*/, "", a); sub(/^[^.]*\./, "", name)
      if (a in of) print of[a] "." name
    }
  }' | sort -u >"$to/test"
[ -s "$to/src" ] || { echo "no procedure found in $1"; exit 1; }
comm -23 "$to/src" "$to/test" >"$to/left"
if [ -s "$to/left" ]; then echo "procedures that no test program calls:"; cat "$to/left"; exit 1; fi
echo "$(wc -l <"$to/src" | tr -d ' ') public procedures, each called by a test program"
