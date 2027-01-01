#!/bin/sh
# wiped.sh SRC : every procedure Wipe... that a public module in the folder SRC of the library exports must be called in tests/wiped/src/Main.ob, which
# looks at every byte of what was wiped. Run it in the folder of the library.
set -eu
export LC_ALL=C
main=tests/wiped/src/Main.ob
[ -d "$1" ] && [ -s "$main" ] || { echo "no folder $1, or no $main"; exit 1; }
to=$(mktemp -d "${TMPDIR:-/tmp}/wiped.XXXXXX"); trap 'rm -rf "$to"' EXIT
(cd "$1" && find . -name '*.ob' ! -path '*/Internal/*' | xargs awk '/^ *PROCEDURE +Wipe[A-Za-z0-9]*\*/ { m = FILENAME; sub(/^\.\//, "", m); sub(/\.ob$/, "", m); gsub(/\//, ".", m); p = $2; sub(/\*.*/, "", p); print m "." p }') | sort >"$to/src"
tr '\n' ' ' <"$main" | tr ';' '\n' | awk '
  / IMPORT / { sub(/.* IMPORT /, ""); many = split($0, part, / *, */); for (i = 1; i <= many; i++) { split(part[i], two, / *:= */); gsub(/ /, "", two[1]); gsub(/ /, "", two[2]); of[two[1]] = two[2] == "" ? two[1] : two[2] } next }
  match($0, /^ [A-Za-z0-9]+\.Wipe[A-Za-z0-9]*\(v\)/) { one = substr($0, 2, RLENGTH - 4); alias = one; sub(/\..*/, "", alias); sub(/^[^.]*/, "", one); print of[alias] one }' | sort >"$to/test"
[ -s "$to/src" ] || { echo "nothing that wipes found in $1"; exit 1; }
if ! cmp -s "$to/src" "$to/test"; then echo "what wipes in src (<) and what $main calls (>):"; diff "$to/src" "$to/test" | grep '^[<>]' | head -20; exit 1; fi
echo "$(wc -l <"$to/src" | tr -d ' ') procedures that wipe, each looked at byte by byte"
