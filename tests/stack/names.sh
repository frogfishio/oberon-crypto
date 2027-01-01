#!/bin/sh
# names.sh PROGRAM FOLDER : the program of this test must look at every public procedure under src, or the list below must say why not.
# Run it in the folder of the library. FOLDER is new and gets what the script writes. It prints what nobody looks at, and what the list or
# the program names but src does not have. At the end it adds a procedure to a copy of src, and must find that nobody looks at it.
set -eu
mkdir -p "$2"
# A pattern for a whole name, and why it is not looked at.
sed 's/  *#.*//' > "$2/left" <<'LIST'
Crypto\.Describe                     # its status is no secret
Crypto\.Argon2id\.(Check|Defaults)   # only numbers for the cost
Crypto\.Scrypt\.Check                # only numbers for the cost
Crypto\.Password\.Defaults           # only numbers for the cost
Crypto\.PasswordBox\.(Defaults|Limits)   # only numbers for the cost
Crypto\.PasswordBox\.(Seal|Open)(Text|Bytes|Key)   # only the call that ends in With, with the usual cost and without associated text
Crypto\.SecretBox\.(Seal|Open)(Text|Bytes)   # only the call that ends in With, without associated text
Crypto\.(Core\.)?Legacy\.SHA1\..*    # broken, only to read old data, and not for a secret
Crypto\.(Core\.)?RSA\..*            # only public keys and signatures
Crypto\.(Core\.)?(X25519|Ed25519|ECDSA|ECDH|MLKEM768|X25519MLKEM768)\.(ImportPublic|ExportPublic|CurveOf|SizeOf|Verify.*)   # only what is public
Crypto\.(Core\.)?Keys\.(KindOf|Read|Write)(Ed25519|X25519|ECDSA|RSA)?(Text|Bytes)?   # only public keys
LIST

# compare SRC OUT : 0 if each public procedure in SRC is looked at or in the list
compare() {
  find "$1" -name '*.ob' ! -path '*/Internal/*' | while read -r file; do
    module=$(echo "${file#"$1"/}" | sed 's,\.ob$,,; s,/,.,g')
    sed -n "s/^ *PROCEDURE  *\([A-Za-z][A-Za-z0-9]*\)\*.*/$module.\1/p" "$file"
  done | sort > "$2.public"
  while read -r pattern; do
    grep -Eq "^($pattern)\$" "$2.public" || echo "in the list, but not in src: $pattern"
  done < "$scratch/left" > "$2.wrong"
  { grep -Ev "^($(paste -s -d '|' "$scratch/left"))\$" "$2.public" || true; } | comm -23 - "$scratch/seen" | sed 's/^/nobody looks at: /' >> "$2.wrong"
  comm -13 "$2.public" "$scratch/seen" | sed 's/^/not in src: /' >> "$2.wrong"
  [ ! -s "$2.wrong" ]
}

scratch=$2
LC_ALL=C; export LC_ALL
"$1" 2 1 27 say | grep -v "^public|" > "$scratch/said"
cut -d'|' -f2 "$scratch/said" | sed 's/,.*//' | grep -v '^nothing$' | sort -u > "$scratch/seen"
compare src "$scratch/real" || { cat "$scratch/real.wrong"; exit 1; }

cp -R src "$scratch/src"
printf 'MODULE Crypto.Forgotten;\nPROCEDURE Sign*(key: ARRAY OF BYTE);\nEND Crypto.Forgotten.\n' > "$scratch/src/Crypto/Forgotten.ob"
if compare "$scratch/src" "$scratch/more"; then echo "a new procedure was not noticed"; exit 1; fi
[ "$(cat "$scratch/more.wrong")" = "nobody looks at: Crypto.Forgotten.Sign" ] || { cat "$scratch/more.wrong"; exit 1; }
