#!/bin/sh
# files.sh WHICH PROGRAM FOLDER : the two examples that work on files. WHICH is hash-file or locked-file, FOLDER is new.
set -eu
mkdir -p "$3"; cd "$3"
: > empty; printf 'abc' > abc; awk 'BEGIN { for (i = 0; i < 20000; i++) printf "%d line\n", i }' > long
for file in empty abc long; do
  if [ "$1" = hash-file ]; then
    want=$(if command -v sha256sum > /dev/null; then sha256sum < $file; else shasum -a 256 < $file; fi); [ "$("$2" $file)" = "${want%% *}" ]
  else
    echo 'open sesame' | "$2" lock $file $file.locked; [ $(($(wc -c < $file.locked))) -gt $(($(wc -c < $file) + 130)) ]
    echo 'open sesame' | "$2" open $file.locked $file.again; cmp $file $file.again
  fi
done
if "$2" missing; then exit 1; fi
if [ "$1" = locked-file ]; then
  # Neither a wrong password nor a cut file gives a new file.
  if echo 'another' | "$2" open long.locked wrong; then exit 1; fi
  head -c 100000 long.locked > cut
  if echo 'open sesame' | "$2" open cut wrong; then exit 1; fi
  [ ! -e wrong ]
fi
echo right
