#!/bin/sh
# build.sh STDLIB FOLDER [SCRUB [--copy]] : copy this library, the standard library in STDLIB and this test to the new FOLDER, and build the test there: FOLDER/debug and FOLDER/release.
# With SCRUB, that file takes the place of src/Crypto/Internal/Scrub.ob. MODES="release" in the environment builds only that one. With --copy nothing is built yet.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P); library=$here/../..
if [ ! -d "$2" ]; then
  mkdir -p "$2/crypto" "$2/stdlib" "$2/client"
  for part in gritpack.toml src docs README.md LICENSE CHANGELOG.md LIMITS.md; do cp -R "$library/$part" "$2/crypto/"; cp -R "$1/$part" "$2/stdlib/"; done
  cp -R "$here/gritpack.toml" "$here/src" "$2/client/"
  { printf 'schema = 2\n\n[resolution]\nworkspace = "prefer-compatible"\n'
    for member in crypto stdlib client; do printf '\n[[members]]\npath = "%s"\nadapter = "native"\nrole = "%s"\n' $member "$([ $member = client ] && echo tooling || echo publishable)"; done; } > "$2/gritpack-workspace.toml"
fi
[ -z "${3-}" ] || cp "$3" "$2/crypto/src/Crypto/Internal/Scrub.ob"
[ "${4-}" != --copy ] || exit 0
cd "$2"
for mode in ${MODES:-debug release}; do
  if [ $mode = release ]; then set -- --release; else set --; fi
  oberon build . --member client "$@" -o $mode > said 2>&1 || { cat said; exit 2; }
done
