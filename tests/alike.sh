#!/bin/sh
# alike.sh SRC : some modules in the folder SRC of the library are one text under several names: HMAC256, HMAC384 and HMAC512, the hashes, SHAKE128 and
# SHAKE256. A repair in one of them must not miss the others. Each is compared with the first of its kind, after its name was put in place of the
# other. Only the lines of tests/alike.txt may differ: table, size and block. "alike.sh SRC list" prints them as they are now. Run it in the
# folder of the library.
set -eu
src=$1; kept=tests/alike.txt
to=$(mktemp -d "${TMPDIR:-/tmp}/alike.XXXXXX"); trap 'rm -rf "$to"' EXIT
# FIRST OTHER WORD-OF-FIRST WORD-OF-OTHER
twin() {
  for f in "$1" "$2"; do [ -s "$src/Crypto/$f.ob" ] || { echo "no module $src/Crypto/$f.ob"; exit 1; }; done
  sed "s/$4/$3/g" "$src/Crypto/$2.ob" >"$to/other"
  diff "$src/Crypto/$1.ob" "$to/other" | sed -n "s|^\([<>]\)  *|$2 \1 |p"
  # A twin that names the first of its kind where it should name itself would look alike.
  sed -n "/$3/s|^ *|$2 ! |p" "$src/Crypto/$2.ob"
}
for n in 384 512; do for f in Core/HMAC HMAC Internal/MAC; do twin "${f}256" "$f$n" 256 $n; done; done >"$to/now"
for h in SHA224 SHA384 SHA512 SHA512x256 SHA3x256 SHA3x512; do twin SHA256 $h SHA256 $h; twin Core/SHA256 Core/$h SHA256 $h; done >>"$to/now"
twin SHAKE128 SHAKE256 SHAKE128 SHAKE256 >>"$to/now"; twin Core/SHAKE128 Core/SHAKE256 SHAKE128 SHAKE256 >>"$to/now"
[ "${2-}" != list ] || { cat "$to/now"; exit 0; }
if ! grep -v '^#' "$kept" | cmp -s - "$to/now"; then
  echo "modules that should be one text differ, now (<) and in $kept (>):"; grep -v '^#' "$kept" | diff "$to/now" - | grep '^[<>]' | head -20; exit 1
fi
echo "20 modules agree with the first of their kind, but for $(wc -l <"$to/now" | tr -d ' ') lines that are listed"
