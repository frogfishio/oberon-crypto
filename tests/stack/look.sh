#!/bin/sh
# look.sh PROGRAM WORK FIRST LAST [RUNS [MODE]] : what do the calls of the parts FIRST to LAST of this test leave on the stack? On macOS arm64 only.
# PROGRAM is the built program of this folder. WORK is a new folder for the copies, which are removed at the end; the report stays there and is printed.
# lldb stops the program after each call and copies 160 KB of memory from outside. The program itself is not changed, and nothing runs in it. Every run has other secrets, and
# is a new process that does the same steps: a byte that is not the same in all copies depends on a secret, unless it belongs to an address on the heap or the program
# prints it as public. Part 29 is another one: see src/Gaps.ob. The parts are 0 to 27, and 29.
# A call that should zero the stack is a finding, too, if many of the bytes below the caller are not zero: that notices a call that zeros nothing and happens to leave no secret.
# In the first 10240 bytes no call leaves more than 153 today when MODE is release, that is, built with -O, and 227 without -O, not counting what is public; the limits are
# 240 and 300. From there to 86016 it is 16 and 85, and the limit is 200. MODE is the name of PROGRAM if it is not given.
# At last three runs without copies note the registers that a called procedure must give back, at the start of the zeros: the procedure that starts them must hold no
# secret there, because with another compiler the zeros may save it among them.
# It ends with 0 if there is no such byte below the caller, except after calls that say why, and if every control was noticed; with 1 if there is; with 2 if nothing was learned.
set -eu
program=$1 work=$2 parts="$3 $4" runs=${5:-6} mode=${6:-$1} size=163840 judge=judge
[ "$3" != 29 ] || { runs=2; judge=gaps; }
here=$(cd "$(dirname "$0")" && pwd -P)
mkdir "$work"
trap 'rm -f "$work"/*.copy "$work/differ" "$work/look.capb"' EXIT
captain build "$here/look.capt" -o "$work/look.capb" > /dev/null
tell() { captain run "$work/look.capb" "$@" --allow-exec --allow-write "$work" --log "$work/last.runlog" 2> "$work/told" || cat "$work/told"; }
"$program" 2 $parts say > "$work/all"
grep -v '^public|' "$work/all" > "$work/names"
stops=$(($(wc -l < "$work/names")))
sp=$(tell where "parts=$parts" "program=$program" "work=$work")
case $sp in '"sp '*) sp=${sp#'"sp '}; sp=${sp%'"'} ;; *) echo "$sp"; exit 2 ;; esac
heap=0x$(nm "$program" | sed -n 's/^\([0-9a-f]*\) . _Look_.*\.var\.bytes$/\1/p')
run=0
while [ $run -lt $runs ]; do
  said=$(tell copy run=$run "parts=$parts" "program=$program" "work=$work" sp=$sp heap=$heap size=$size)
  [ "$said" = '"copied"' ] || { echo "run $run: $said"; exit 2; }
  [ $(($(wc -c < "$work/$run.copy"))) -eq $((stops * size)) ] || { echo "run $run: not all stops were copied"; exit 2; }
  grep -q '^Process .* exited with status = 0 ' "$work/$run.said" || { echo "run $run: the program did not end after the last stop"; exit 2; }
  run=$((run + 1))
done
if [ $judge = judge ]; then
  other=1
  while [ $other -lt $runs ]; do cmp -l "$work/0.copy" "$work/$other.copy" || [ $? -eq 1 ]; other=$((other + 1)); done | sort -n -u -k1,1 > "$work/differ"
  case $mode in *release) limit=240 ;; *) limit=300 ;; esac
  set -- runs=$runs limit=$limit deep=200
else set --
fi
said=$(tell $judge "work=$work" "$@" size=$size)
case $said in '"good"'|'"findings"') ;; *) echo "$said"; exit 2 ;; esac
if [ $judge = judge ]; then
  run=0
  while [ $run -lt 3 ]; do
    noted=$(tell hold run=$run "parts=$parts" "program=$program" "work=$work" heap=$heap)
    [ "$noted" = '"noted"' ] || { echo "run $run: $noted"; exit 2; }
    run=$((run + 1))
  done
  mv "$work/report" "$work/report.stack"
  held=$(tell held "work=$work" runs=3)
  case $held in '"good"') ;; '"findings"') said=$held ;; *) echo "$held"; exit 2 ;; esac
  cat "$work/report.stack" "$work/report"
else cat "$work/report"; fi
[ "$said" = '"good"' ] || exit 1
