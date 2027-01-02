#!/usr/bin/env bash
# Signs the app in each IPA with zsign (1.1.3) and with rsign, both at the same made-up time, and
# checks that the two folders are the same to the byte. Linux; needs a C compiler.
#   compare.sh RSIGN ZSIGN P12 PASSWORD PROFILE IPA...
# JOBS=4: four IPAs at a time. OPTIONS="-b com.example.app -S": more options for both (with absolute paths)
set -euo pipefail
export rsign=$(realpath "$1") zsign=$(realpath "$2") p12=$(realpath "$3") password=$4 profile=$(realpath "$5")
shift 5
export tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo '#include <time.h>
time_t time(time_t *t) { if (t) *t = 1700000000; return 1700000000; }' | cc -shared -fPIC -xc - -o "$tmp/time.so"

one() {
	set -euo pipefail
	work=$(mktemp -d -p "$tmp")
	trap 'rm -rf "$work"' EXIT
	"$rsign" extract "$1" "$work/a" >"$work/log" 2>&1 || { echo "$1: $(tail -1 "$work/log")"; return 1; }
	find "$work/a" -mindepth 4 -name embedded.mobileprovision -delete # zsign leaves old ones in extensions
	cp -a "$work/a" "$work/b"
	a=$(echo "$work"/a/Payload/*.app) b=$(echo "$work"/b/Payload/*.app)
	# zsign leaves a cache folder where it is started
	(cd "$work" && LD_PRELOAD="$tmp/time.so" "$zsign" -f -k "$p12" -p "$password" -m "$profile" ${OPTIONS:-} "$a") >"$work/log" 2>&1 || { echo "$1: zsign: $(tail -1 "$work/log")"; return 1; }
	LD_PRELOAD="$tmp/time.so" "$rsign" -k "$p12" -p "$password" -m "$profile" ${OPTIONS:-} "$b" >"$work/log" 2>&1 || { echo "$1: rsign: $(tail -1 "$work/log")"; return 1; }
	for x in a b; do (cd "$work/$x" && find . -printf '%p %y %l\n' | sort) >"$work/$x.list"; done
	diff "$work/a.list" "$work/b.list" >"$work/diff" && diff -r --no-dereference "$work/a" "$work/b" >>"$work/diff" || { echo "$1: DIFFERENT"; head -5 "$work/diff"; return 1; }
	"$rsign" verify "$b" >"$work/verify" 2>&1 || { echo "$1: verify: $(head -5 "$work/verify")"; return 1; }
	echo "$1: the same ($(wc -l <"$work/a.list") entries)"
}
export -f one
printf '%s\0' "$@" | xargs -0 -P"${JOBS:-1}" -n1 bash -c 'one "$0"'
