#!/bin/sh
# faults.sh BAR STDLIB WORK [FAULT...] : does the test notice the faults of faults.txt? BAR is the bar.json that holds them. WORK is a new folder.
# Each is planted in a copy of the library and built in the modes that faults.txt names: name, part, modes, and the call where it has to show. Three runs are enough for that.
# stack-margin needs the smaller zeros of tests/host/margin.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P); bar=$1 stdlib=$2 work=$3; shift 3
mkdir -p "$work"; missed=0
captain build "$here/look.capt" -o "$work/plant.capb" > /dev/null
while read -r id part modes call <&3; do
  case " ${*:-$id} " in *" $id "*) ;; *) continue ;; esac
  place=$work/$id scrub=
  [ $id != stack-margin ] || scrub=$here/../host/margin/Crypto/Internal/Scrub.ob
  modes=$(echo $modes | tr , " ")
  sh "$here/build.sh" "$stdlib" "$place" "$scrub" --copy
  said=$(captain run "$work/plant.capb" plant "bar=$bar" id=$id "library=$place/crypto" --allow-exec --allow-write "$place" --log "$place/plant.runlog" 2>&1 | tail -1)
  [ "$said" = '""' ] || { echo "NOT PLANTED $id: $said"; missed=1; continue; }
  MODES=$modes sh "$here/build.sh" "$stdlib" "$place"
  for mode in $modes; do
    status=0; sh "$here/look.sh" "$place/$mode" "$place/look-$mode" $part $part 3 > "$place/$mode.txt" 2>&1 || status=$?
    if [ $status -eq 1 ] && grep "^FOUND [0-9]*|" "$place/$mode.txt" | cut -d'|' -f2 | grep -Fqx "$call"; then echo "caught $id, $mode: $(grep -c '^FOUND' "$place/$mode.txt") findings, one after $call"
    else echo "MISSED $id, $mode: status $status, $(tail -1 "$place/$mode.txt")"; missed=1; fi
  done
  rm -rf "$place/crypto" "$place/stdlib" "$place/client"
done 3< "$here/faults.txt"
exit $missed
