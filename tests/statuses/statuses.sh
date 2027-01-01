#!/bin/sh
# statuses.sh WORKSPACE FOLDER EXAMPLE... : what if a call in an example fails, or says yes where it must say no? Each line of faults.txt changes one place
# in an example. The changed program must end with an error, and in the words that the line names. First each example runs as it is, and all that it says is
# looked at. An EXAMPLE is a folder of examples/, or readme: readme/Main.ob beside this file has the short pieces of README.md. Run it in the folder of the
# library. WORKSPACE holds the library, the standard library and one program in the folder client. It is copied to FOLDER, which is new.
# A program that hangs hangs this script: whoever runs it sets a limit, as the bar does.
set -u
export LC_ALL=C
mkdir -p "$2" && work=$(cd "$2" && pwd -P) && cp -R "$1" "$work/workspace" && rm -r "$work/workspace/client" || exit 1
here=$(pwd -P); shift 2

# Every line of code in README.md must be in an example or in readme/Main.ob. Comments, spaces and the lists of procedures (NAME*) do not count.
plain() { sed -e 's/(\*[^*]*\*)//g' -e 's/^[ |]*//' -e 's/[ ;]*$//' -e '/^$/d' -e '/^\.\.\.$/d' -e '/^PROCEDURE [A-Za-z0-9]*\*/d' -e '/^CONST [A-Za-z0-9]*\*/d' -e '/^TYPE [A-Za-z0-9]*\*/d'; }
awk '/^ *```oberon$/ { on = 1; next } /^ *```$/ { on = 0 } on' README.md | plain > "$work/readme"
cat examples/*/Main.ob tests/statuses/readme/Main.ob | plain > "$work/code"
if grep -vxFf "$work/code" "$work/readme" > "$work/only"; then echo 'only in README.md:'; cat "$work/only"; exit 1; fi

text_of() { if [ "$1" = readme ]; then echo tests/statuses/readme/Main.ob; else echo "examples/$1/Main.ob"; fi; }
build() { # the program $work/Main.ob
  rm -rf "$work/workspace/client" && mkdir -p "$work/workspace/client/src" && cp examples/gritpack.toml "$work/workspace/client/" && cp "$work/Main.ob" "$work/workspace/client/src/" || exit 1
  (cd "$work/workspace" && oberon build client --release -q -o "$work/program") > "$work/said" 2>&1
}
says() { [ $code = 0 ] && printf '%s\n' "$said" | WANT=$1 awk '{ all = all $0 "\n" } END { exit all !~ ("^" ENVIRON["WANT"] "\n$") }' || { echo "exit status $code, it prints: $said"; return 1; }; }
judge() { # EXAMPLE: the program must end well and say just this. A dot stands for any letter.
  case $1 in hash-file | locked-file) rm -rf "$work/files"; sh "$here/tests/files.sh" "$1" "$work/program" "$work/files"; return ;; esac
  rm -rf "$work/run"; mkdir "$work/run"; said=$(cd "$work/run" && "$work/program" 2>&1); code=$?
  ok='The operation succeeded.' no='The data or its signature was changed, or the key does not fit.' ten='[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
  case $1 in
    src) says '' ;;
    box) says "With the right key: $ok
The text: Meet at noon.
With another key: $no" ;;
    encapsulation) says "Bob reads the message: $ok" ;;
    file) says "The file, sealed and opened again: $ok" ;;
    keys | readme) says "$ok" ;;
    mac) says 05662c60eb9c2ed5bcaacda88d7700c730bd2c67a87c8504537f14eff51407e2 ;;
    password) says "[$]argon2id[$]v=19[$]m=19456,t=2,p=1[$][A-Za-z0-9+/]*[$][A-Za-z0-9+/]*
The right password: $ok
Another password: $no" ;;
    password-box) says "With the right password: $ok
The text: Meet at noon.
With another password: $no" ;;
    random) says "A token: $ten$ten$ten$ten$ten$ten$ten$ten
A die: [1-6]" ;;
    signatures) says "The message: $ok
A forged one: $no" ;;
    *) echo "statuses.sh: what is $1?"; exit 2 ;;
  esac
}

wrong=0 ran=0
for example in "$@"; do
  cp "$(text_of "$example")" "$work/Main.ob" || exit 1
  build && judge "$example" > "$work/said" 2>&1 || { echo "$example, unchanged:"; cat "$work/said"; wrong=1; }
  while IFS='|' read -r id for old new sees <&3; do
    [ "$for" = "$example" ] || continue
    ran=$((ran + 1)); [ -n "$sees" ] || { echo "$id: nothing to see"; exit 1; }
    # <NL> is a line end. The text must be there once.
    OLD=$old NEW=$new awk 'BEGIN { RS = "\001"; o = ENVIRON["OLD"]; n = ENVIRON["NEW"]; gsub("<NL>", "\n", o); gsub("<NL>", "\n", n) }
      { p = index($0, o); if (!p || index(substr($0, p + 1), o)) exit 1; printf "%s%s%s", substr($0, 1, p - 1), n, substr($0, p + length(o)) }' "$(text_of "$example")" > "$work/Main.ob" ||
      { echo "$id: does not fit exactly once"; wrong=1; continue; }
    if ! build; then echo "$id: does not compile"; cat "$work/said"; wrong=1
    elif judge "$example" > "$work/said" 2>&1; then echo "$id: nobody sees it"; wrong=1
    elif ! grep -qF -- "$sees" "$work/said"; then echo "$id: seen, but not \"$sees\":"; cat "$work/said"; wrong=1
    elif grep -q 'exit status 0,' "$work/said" && [ "${sees#*exit status 0,}" = "$sees" ]; then echo "$id: it says so, but ends as if all were well"; cat "$work/said"; wrong=1
    fi
  done 3< tests/statuses/faults.txt
done
[ $ran -gt 0 ] || { echo "no line of faults.txt is for: $*"; exit 1; }
[ $wrong = 0 ] && echo "$ran changed programs, all as they should be"; exit $wrong
