#!/bin/sh
# compile.sh WORKSPACE FOLDER : the program here that no test runs, because it only measures, must compile
# all the same. A call that changes in the library would else leave it behind. Run it in the folder of the library.
# WORKSPACE holds the library, the standard library and one program in the folder client. It is copied to FOLDER, which is new.
set -eu
mkdir -p "$2"; to=$(cd "$2" && pwd -P)
cp -R "$1" "$to/workspace"
wrong=0
for program in tools/speed; do
  mv "$to/workspace/client" "$to/before-$(echo $program | tr / -)"
  mkdir "$to/workspace/client"
  cp -R "tests/$program/gritpack.toml" "tests/$program/src" "$to/workspace/client/"
  if (cd "$to/workspace" && oberon check client) > "$to/said" 2>&1; then echo "$program compiles"
  else echo "$program does not compile:"; tail -5 "$to/said"; wrong=1; fi
done
exit $wrong
