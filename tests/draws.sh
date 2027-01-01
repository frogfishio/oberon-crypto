#!/bin/sh
# draws.sh SRC : every procedure in the folder SRC of the library that asks another module for random bytes must stand in
# tests/random-script/draws.txt, with the procedures of tests/random-script/src/Main.ob that refuse it the bytes. Run it in the folder of the library.
# Asking means to name a procedure of Host.Random, or one that asks in turn, however many modules lie between and however the IMPORT is written.
# src may hold no EXTERN and no other module of Host, so there is no other way to the system from here. What this does not see: a library
# besides this one, @oberon/stdlib, that draws under another name.
set -eu
list=tests/random-script/draws.txt main=tests/random-script/src/Main.ob
to=$(mktemp -d "${TMPDIR:-/tmp}/draws.XXXXXX"); trap 'rm -rf "$to"' EXIT
find "$1" -name '*.ob' | sort >"$to/files"; [ -s "$to/files" ] || { echo "no module in $1"; exit 1; }
# One token a line, without comments and texts, and @FILE in front of each file.
while read -r file; do
  echo "@${file#"$1"/}"
  awk '{ text = text $0 "\n" }
    END {
      many = split(text, c, ""); word = ""
      for (i = 1; i <= many; i++) {
        if (c[i] == "(" && c[i + 1] == "*") { deep++; i++; if (word != "") print word; word = ""; continue }
        if (deep) { if (c[i] == "*" && c[i + 1] == ")") { deep--; i++ } continue }
        if (c[i] ~ /[A-Za-z0-9]/) { word = word c[i]; continue }
        if (word != "") print word; word = ""
        if (c[i] == "\"") { i++; while (i <= many && c[i] != "\"") i++; print "TEXT"; continue }
        if (c[i] !~ /[ \t\r\n]/) print c[i]
      }
      if (word != "") print word
    }' "$file"
done <"$to/files" >"$to/tokens"
awk '
  /^@/ { n++; file[n] = substr($0, 2); t[n] = 0; next }
  { tok[n, ++t[n]] = $0 }
  END {
    for (f = 1; f <= n; f++) {
      m = ""; for (i = 1; i <= t[f] && tok[f, i] != "MODULE"; i++); for (i++; i <= t[f] && tok[f, i] != ";"; i++) m = m tok[f, i]
      where[m] = file[f]; split("", alias); proc = "(body)"; depth = 0
      for (; i <= t[f]; i++) {
        w = tok[f, i]
        if (w == "EXTERN") print "! " file[f] ": EXTERN"
        else if (w == "IMPORT") {
          for (i++; ; i++) {
            w = tok[f, i]
            if (w == "," || w == ";") { a = short == "" ? long : short; alias[a] = long; if (long ~ /^Host([.]|$)/ && long != "Host.Random") print "! " file[f] ": IMPORT " long; short = long = ""; if (w == ";") break }
            else if (w == ":") { short = long; long = ""; i++ }
            else long = long w
          }
        }
        else if (w == "PROCEDURE" && tok[f, i + 1] ~ /^[A-Za-z]/) { outer[++depth] = proc; proc = tok[f, i + 1]; own[m, proc] = 1; i++ }
        else if (w == "END" && tok[f, i + 1] == proc) { proc = outer[depth--]; i++ }
        else if (w ~ /^[A-Za-z]/ && tok[f, i - 1] != ".") {
          if (tok[f, i + 1] == "." && (w in alias)) { e++; from[e] = m SUBSEP proc; to_[e] = alias[w] SUBSEP tok[f, i + 2]; far[e] = 1 }
          else { e++; from[e] = m SUBSEP proc; to_[e] = m SUBSEP w; far[e] = 0 }
        }
      }
    }
    do {
      more = 0
      for (i = 1; i <= e; i++) { split(to_[i], x, SUBSEP); if (!(from[i] in draws) && (x[1] == "Host.Random" || (to_[i] in draws) && (to_[i] in own))) { draws[from[i]] = 1; more = 1 } }
    } while (more)
    for (i = 1; i <= e; i++) if (far[i] && (from[i] in draws)) { split(to_[i], x, SUBSEP); if (x[1] == "Host.Random" || (to_[i] in draws) && (to_[i] in own)) { split(from[i], y, SUBSEP); print where[y[1]], y[2] } }
  }' "$to/tokens" | sort >"$to/found"
wrong=0
if grep '^!' "$to/found"; then echo "another way to the system than Host.Random"; wrong=1; fi
grep -v '^!' "$to/found" >"$to/src" || { echo "no draw found in $1"; exit 1; }
sed -n '/^[^#]/s/ *|.*//p' "$list" | sort >"$to/list"
cmp -s "$to/src" "$to/list" || { echo "src (<) and $list (>) differ:"; diff "$to/src" "$to/list" | grep '^[<>]'; wrong=1; }
for test in $(sed -n '/^[^#]/s/.*| *//p' "$list" | tr ',' ' ' | tr ' ' '\n' | sort -u); do
  grep -q "^PROCEDURE $test\\b" "$main" || { echo "$main has no $test"; wrong=1; }
done
[ $wrong = 1 ] || echo "$(wc -l <"$to/src" | tr -d ' ') procedures that ask another module for random bytes, each with a test"
exit $wrong
