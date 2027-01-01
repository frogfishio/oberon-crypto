#!/bin/sh
# limits.sh SRC : every constant that a module in the folder SRC of the library exports must stand in tests/limits/src/Main.ob with its value as a
# number: a test that takes a limit from the library passes whatever the limit is. The program itself compares the numbers. Run it in the folder of
# the library.
set -eu
main=tests/limits/src/Main.ob
[ -d "$1" ] && [ -s "$main" ] || { echo "no folder $1, or no $main"; exit 1; }
# MODULE.NAME of every exported constant. Comments are taken out first, also those of more than one line.
exported() {
  find "$1" -name '*.ob' | LC_ALL=C sort | while read -r file; do
    awk '
      { text = text $0 "\n" }
      END {
        for (deep = 0; text != "";) {
          open = index(text, "(*"); shut = index(text, "*)")
          if (open && (!shut || open < shut)) { if (!deep) code = code substr(text, 1, open - 1) " "; deep++; text = substr(text, open + 2) }
          else if (deep && shut) { deep--; text = substr(text, shut + 2) }
          else { if (!deep) code = code text; text = "" }
        }
        gsub(/[ \t\n]+/, " ", code); many = split(code, part, / *; */)
        for (i = 1; i <= many; i++) {
          p = " " part[i] " "
          if (match(p, / MODULE [A-Za-z0-9.]+/)) module = substr(p, RSTART + 8, RLENGTH - 8)
          if (match(p, / (TYPE|VAR|PROCEDURE|BEGIN) /)) constant = 0
          if (match(p, /^ CONST /)) { constant = 1; p = substr(p, 7) }
          if (constant && match(p, /^ [A-Za-z][A-Za-z0-9]*\* *=/)) { name = substr(p, 2); sub(/\*.*/, "", name); print module "." name }
        }
      }' "$file"
  done | LC_ALL=C sort
}
# The same names from the program: its aliases, then each "ASSERT(ALIAS.NAME = NUMBER)".
stated() {
  tr '\n;' ' \n' <"$main" | awk '
    / IMPORT / { sub(/.* IMPORT /, ""); many = split($0, part, / *, */); for (i = 1; i <= many; i++) { split(part[i], two, / *:= */); gsub(/ /, "", two[1]); gsub(/ /, "", two[2]); of[two[1]] = two[2] == "" ? two[1] : two[2] } next }
    match($0, /ASSERT\([A-Za-z0-9]+\.[A-Za-z0-9]+ = [0-9]+\)/) { one = substr($0, RSTART + 7, RLENGTH - 8); sub(/ .*/, "", one); alias = one; sub(/\..*/, "", alias); sub(/^[^.]*/, "", one); print of[alias] one }' | LC_ALL=C sort
}
to=$(mktemp -d "${TMPDIR:-/tmp}/limits.XXXXXX"); trap 'rm -rf "$to"' EXIT
exported "$1" >"$to/src"; stated >"$to/test"
[ -s "$to/src" ] || { echo "no exported constant found in $1"; exit 1; }
if ! cmp -s "$to/src" "$to/test"; then echo "constants of src (<) and those that $main compares (>):"; diff "$to/src" "$to/test" | grep '^[<>]' | head -20; exit 1; fi
echo "$(wc -l <"$to/src" | tr -d ' ') exported constants, each with a number of its own"
