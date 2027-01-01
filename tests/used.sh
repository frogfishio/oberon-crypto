#!/bin/sh
# used.sh: every module of a test program is imported by another one of it, and every procedure without parameters is called. A test that is
# written and never run passes for ever. First it takes one import and one call out of a copy, and must notice both.
set -eu
export LC_ALL=C
tests=$(cd "$(dirname "$0")" && pwd -P); d=$(mktemp -d "${TMPDIR:-/tmp}/used.XXXXXX"); trap 'rm -rf "$d"' EXIT
look() { # FOLDER: names what is not used in the program whose modules lie there
  find "$1" -name '*.ob' | sort | tr '\n' '\0' | xargs -0 awk '
    FNR == 1 { file = FILENAME; sub(/.*\//, "", file); sub(/\.ob$/, "", file); files[file] = 1; deep = 0 }
    { line = ""; text = $0; quoted = 0
      while (text != "") {
        two = substr(text, 1, 2); c = substr(text, 1, 1)
        if (!quoted && two == "(*") { deep++; text = substr(text, 3); continue }
        if (deep) { if (two == "*)") { deep--; text = substr(text, 3) } else text = substr(text, 2); continue }
        if (c == "\"") { quoted = !quoted; text = substr(text, 2); continue }
        if (!quoted) line = line c
        text = substr(text, 2)
      }
      if (match(line, /^ *PROCEDURE [A-Za-z0-9_]+\*? *;/)) { p = line; sub(/^ *PROCEDURE /, "", p); gsub(/[*; ].*/, "", p); own[file "." p] = 1; line = substr(line, RSTART + RLENGTH) }
      gsub(/END [A-Za-z0-9_]+ *[.;]/, "END;", line); sub(/^ *MODULE [A-Za-z0-9_]+/, "", line)
      gsub(/[^A-Za-z0-9_]+/, " ", line); n = split(line, w, " "); for (i = 1; i <= n; i++) said[file, w[i]] = 1
    }
    END {
      for (m in files) if (m != "Main") { found = 0; for (f in files) if (f != m && (f, m) in said) found = 1; if (!found) print m " is imported by no module" }
      for (q in own) { split(q, a, "."); found = 0; for (f in files) if ((f, a[2]) in said && (f == a[1] || (f, a[1]) in said)) found = 1; if (!found) print q " is never called" }
    }' | sort
}
cp -R "$tests/src" "$d/import"; cp -R "$tests/src" "$d/call"
sed 's/CheckBLAKE2s[,;.][^ ]*//' "$tests/src/Main.ob" >"$d/import/Main.ob"; sed 's/^BEGIN Published; /BEGIN /' "$tests/src/CheckBLAKE2s.ob" >"$d/call/CheckBLAKE2s.ob"
look "$d/import" | grep -qx 'CheckBLAKE2s is imported by no module' && [ "$(look "$d/call")" = 'CheckBLAKE2s.Published is never called' ] || { echo 'used.sh does not notice what was taken out'; exit 1; }
bad=0; n=0
for s in $(find "$tests" -name src -type d | sort); do
  n=$((n + 1)); out=$(look "$s"); [ -z "$out" ] || { bad=1; echo "$out" | sed "s|^|${s#"$tests/"}: |"; }
done
[ $bad = 0 ] || { echo 'a test that never runs'; exit 1; }
echo "$n test programs: every module is imported and every procedure without parameters is called"
