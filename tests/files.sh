#!/bin/sh
# files.sh WHICH PROGRAM FOLDER : the two examples that work on files. WHICH is hash-file or locked-file, FOLDER is new. Looks at the exit status, at all
# that the program says and at the files. Each program also gets inputs that it must refuse.
set -u
mkdir -p "$3" && cd "$3" || exit 1
: > empty; printf 'abc' > abc; awk 'BEGIN { for (i = 0; i < 20000; i++) printf "%d line\n", i }' > long
wrong() { echo "$1: exit status $code, it prints: $said"; exit 1; }
# The program has run: it must have ended well and said only this, or it must have failed with these words.
good() { [ $code = 0 ] && [ "$said" = "$2" ] || wrong "$1"; }
bad() { [ $code != 0 ] && [ "$said" = "$2" ] || wrong "$1"; }
fine='The operation succeeded.' changed='The data or its signature was changed, or the key does not fit.'
if [ "$1" = hash-file ]; then
  for file in empty abc long; do
    want=$(if command -v sha256sum > /dev/null; then sha256sum < $file; else shasum -a 256 < $file; fi)
    said=$("$2" $file); code=$?; good $file "${want%% *}"
  done
  said=$("$2" missing); code=$?; bad 'a file that is not there' 'The file cannot be read.'
  said=$("$2" .); code=$?; bad 'a folder' 'The file cannot be read.'
  said=$("$2"); code=$?; bad 'no name' 'Give the name of a file.'
else
  for file in empty abc long; do
    said=$(echo 'open sesame' | "$2" lock $file $file.locked); code=$?; good "lock $file" "$fine"
    [ $(($(wc -c < $file.locked))) -gt $(($(wc -c < $file) + 130)) ] || wrong "the length of $file.locked"
    said=$(echo 'open sesame' | "$2" open $file.locked $file.again); code=$?; good "open $file" "$fine"; cmp $file $file.again || exit 1
  done
  # Nothing of this gives a new file, whole or not.
  mkdir empty-folder; ls -A > before
  said=$(echo 'another' | "$2" open long.locked wrong); code=$?; bad 'another password' "$changed"
  head -c 100000 long.locked > cut; said=$(echo 'open sesame' | "$2" open cut wrong); code=$?; bad 'a file that is cut' "$changed"
  head -c 60000 long.locked > cut; said=$(echo 'open sesame' | "$2" open cut wrong); code=$?; bad 'a file that is cut early' "$changed"
  head -c 100 long.locked > cut; said=$(echo 'open sesame' | "$2" open cut wrong); code=$?; bad 'a file that is cut in its key' 'The text or key is malformed.'
  rm cut
  ask='Give a password as the first line of the input, with a line end.'
  said=$(printf 'open sesame' | "$2" lock abc wrong); code=$?; bad 'a password without a line end' "$ask"
  said=$("$2" lock abc wrong < empty); code=$?; bad 'no password' "$ask"
  said=$("$2" lock abc wrong < .); code=$?; bad 'an input that cannot be read' "$ask"
  said=$(echo | "$2" lock abc wrong); code=$?; bad 'an empty password' 'The key is missing, malformed or unsafe.'
  said=$(printf '\377\n' | "$2" lock abc wrong); code=$?; bad 'a password that is no text' "$ask"
  said=$(echo 'open sesame' | "$2" lock missing wrong); code=$?; bad 'a file that is not there' 'The file cannot be read.'
  said=$(echo 'open sesame' | "$2" lock abc missing/wrong); code=$?; bad 'a new file in no folder' 'The new file cannot be written.'
  usage='Give lock or open, the name of a file, and the name of the new file.'
  said=$(echo 'open sesame' | "$2" lock abc); code=$?; bad 'one name' "$usage"
  said=$(echo 'open sesame' | "$2" unlock abc wrong); code=$?; bad 'another word' "$usage"
  rm before; ls -A > after; said=$(ls -A | tr '\n' ' '); code=0
  [ "$said" = "abc abc.again abc.locked after empty empty-folder empty.again empty.locked long long.again long.locked " ] || wrong 'files that should not be there'
fi
echo right
