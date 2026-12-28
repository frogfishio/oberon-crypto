#!/bin/sh
# division.sh PROGRAM : Random.Below must not divide a drawn number, because the time of a division depends on it. The two divisions of
# public numbers in Crypto.Internal.Uniform.Pick stay (on x86-64 each has a short form, div, beside it, which does not count). So its machine code, and that of BelowWork if Pick became a part of it, has two.
command -v objdump > /dev/null || { echo "not available here: objdump" >&2; exit 1; }
"$1" || exit 1
objdump -d "$1" | awk '
  /^[0-9a-f]+ <.*>:$/ { name = ""; if ($0 ~ /Uniform[^>]*\.Pick>/) name = "Pick"; if ($0 ~ /Random[^>]*\.BelowWork>/) name = "BelowWork" }
  name != "" { lines[name]++; if ($0 ~ /[ \t](sdiv|idiv|idivq)[ \t]/) divisions[name]++ }
  END {
    if (lines["BelowWork"] < 20) { print "no machine code of BelowWork"; exit 1 }
    most = divisions["Pick"] > divisions["BelowWork"] ? divisions["Pick"] : divisions["BelowWork"]
    print most " divisions"; exit most != 2
  }'
