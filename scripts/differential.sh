#!/bin/sh
# Large-corpus differential test: baler against 7-Zip and libarchive (bsdtar).
#
#   scripts/differential.sh [SOURCE_DIR] [EXTRA_ARCHIVE_DIR]
#
# Builds archives of SOURCE_DIR (default: crates/) with every system archiver it finds,
# then extracts each one with baler, 7z and bsdtar and compares the trees: names, kinds,
# sizes, permission bits, link targets and contents (mtimes too with DIFF_MTIMES=1).
# Archives in EXTRA_ARCHIVE_DIR (any you have lying around) are compared the same way,
# though only between the tools, since there is no source tree for them.
# Also the reverse: archives baler creates, extracted by 7z and bsdtar.
#
# Work happens under target/shared/differential (deleted at the end unless KEEP=1).
# Prints one line per comparison and a summary; exits non-zero on any disagreement.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$(cd "${1:-$ROOT/crates}" && pwd)
EXTRA=${2:-}
WORK=${WORK:-$ROOT/target/shared/differential}
BALER=${BALER:-}
rm -rf "$WORK"
mkdir -p "$WORK/a"

if [ -z "$BALER" ]; then
	(cd "$ROOT" && CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target/shared} cargo build -q -j 2 -p baler-cli) || exit 1
	BALER=$ROOT/${CARGO_TARGET_DIR:-target/shared}/debug/baler
fi

have() { command -v "$1" >/dev/null 2>&1; }
pass=0
fail=0
skip=0

# A canonical manifest of a tree: kind, permission bits, size, link target, content hash.
manifest() {
	if [ "${MODES:-1}" = 1 ]; then m='%m'; else m='-'; fi
	(cd "$1" && find . -mindepth 1 \( -type d -printf "d $m %p\\n" \) -o \
		\( -type l -printf 'l - %p -> %l\n' \) -o \
		\( -type f -printf "f $m %s %p\\n" \) | sort)
	if [ "${DIFF_MTIMES:-0}" = 1 ]; then
		(cd "$1" && find . -mindepth 1 -type f -printf 't %TY%Tm%Td%TH%TM %p\n' | sort)
	fi
	(cd "$1" && find . -type f -exec sha256sum {} + | sort -k2)
}

compare() { # label dirA dirB
	manifest "$2" >"$WORK/m1"
	manifest "$3" >"$WORK/m2"
	if cmp -s "$WORK/m1" "$WORK/m2"; then
		pass=$((pass + 1))
		echo "ok    $1"
	else
		fail=$((fail + 1))
		echo "DIFF  $1"
		diff "$WORK/m1" "$WORK/m2" | head -20 | sed 's/^/      /'
	fi
}

# Extracts archive $2 into dir $3 with tool $1; returns non-zero if the tool cannot.
extract() {
	# Archives may hold directories without write permission.
	[ -d "$3" ] && chmod -R u+rwx "$3" 2>/dev/null
	rm -rf "$3"
	mkdir -p "$3"
	case $1 in
	baler) "$BALER" x -q -o "$3" "$2" </dev/null >/dev/null 2>"$WORK/err" ;;
	7z)
		case $2 in
		# 7-Zip opens one layer at a time; it has no lzip or lz4, so check it got something.
		*.tar.*) 7z x -so "$2" 2>/dev/null | 7z x -bd -y -snl -si -ttar -o"$3" >/dev/null 2>"$WORK/err" &&
			[ -n "$(ls -A "$3")" ] ;;
		*) 7z x -bd -y -snl -o"$3" "$2" </dev/null >/dev/null 2>"$WORK/err" ;;
		esac
		;;
	bsdtar) bsdtar -xf "$2" -C "$3" </dev/null 2>"$WORK/err" ;;
	esac
}

# Tool-made archives of SRC.
cd "$(dirname "$SRC")" || exit 1
name=$(basename "$SRC")
make() { # file tool... -- command
	out=$WORK/a/$1
	shift
	while [ "$1" != "--" ]; do
		have "$1" || { skip=$((skip + 1)); echo "skip  $(basename "$out") (no $1)"; return; }
		shift
	done
	shift
	sh -c "$*" >/dev/null 2>&1 || { echo "skip  $(basename "$out") (creation failed)"; rm -f "$out"; }
}
make gnu.tar tar -- "tar --format=gnu -cf '$WORK/a/gnu.tar' '$name'"
make pax.tar tar -- "tar --format=pax -cf '$WORK/a/pax.tar' '$name'"
make t.tar.gz tar gzip -- "tar -cf - '$name' | gzip -c > '$WORK/a/t.tar.gz'"
make t.tar.bz2 tar bzip2 -- "tar -cf - '$name' | bzip2 -c > '$WORK/a/t.tar.bz2'"
make t.tar.xz tar xz -- "tar -cf - '$name' | xz -T2 -c > '$WORK/a/t.tar.xz'"
make t.tar.zst tar zstd -- "tar -cf - '$name' | zstd -q -c > '$WORK/a/t.tar.zst'"
make t.tar.lz4 tar lz4 -- "tar -cf - '$name' | lz4 -q -c > '$WORK/a/t.tar.lz4'"
make t.tar.lz tar lzip -- "tar -cf - '$name' | lzip -c > '$WORK/a/t.tar.lz'"
make newc.cpio bsdtar -- "bsdtar --format=newc -cf '$WORK/a/newc.cpio' '$name'"
make info.zip zip -- "zip -qry '$WORK/a/info.zip' '$name'"
make 7z.zip 7z -- "7z a -bd -tzip -snl '$WORK/a/7z.zip' '$name'"
make t.7z 7z -- "7z a -bd -snl '$WORK/a/t.7z' '$name'"
make solid.7z 7z -- "7z a -bd -snl -ms=on -m0=lzma2 -mx=9 '$WORK/a/solid.7z' '$name'"
make bsd.7z bsdtar -- "bsdtar --format=7zip -cf '$WORK/a/bsd.7z' '$name'"
make t5.rar rar -- "rar a -idq -ol -r '$WORK/a/t5.rar' '$name'"

for f in "$WORK"/a/*; do
	[ -f "$f" ] || continue
	b=$(basename "$f")
	if extract baler "$f" "$WORK/x.baler"; then
		compare "$b: baler vs source" "$SRC" "$WORK/x.baler/$name"
	else
		fail=$((fail + 1))
		echo "FAIL  $b: baler: $(head -c 300 "$WORK/err")"
	fi
	for tool in 7z bsdtar; do
		have $tool || continue
		if extract $tool "$f" "$WORK/x.$tool"; then
			compare "$b: baler vs $tool" "$WORK/x.$tool" "$WORK/x.baler"
		else
			echo "note  $b: $tool cannot extract it"
		fi
	done
done

# Archives baler makes, read by the tools.
for ext in tar tar.gz tar.zst tar.xz tar.bz2 zip 7z; do
	out=$WORK/b/baler.$ext
	mkdir -p "$WORK/b"
	if ! "$BALER" c -q "$out" "$SRC" >/dev/null 2>"$WORK/err"; then
		fail=$((fail + 1))
		echo "FAIL  baler cannot create .$ext: $(head -c 300 "$WORK/err")"
		continue
	fi
	for tool in 7z bsdtar; do
		have $tool || continue
		if extract $tool "$out" "$WORK/y.$tool"; then
			compare "baler.$ext read by $tool" "$SRC" "$WORK/y.$tool/$name"
		else
			fail=$((fail + 1))
			echo "FAIL  baler.$ext: $tool cannot extract it: $(head -c 300 "$WORK/err")"
		fi
	done
done

# Archives from elsewhere: the tools against each other. Many formats store no permission
# bits, and each tool then picks its own default, so modes are not compared here.
if [ -n "$EXTRA" ]; then
	MODES=0
	find "$EXTRA" -type f | sort >"$WORK/extra.list"
	while read -r f; do
		extract baler "$f" "$WORK/x.baler" || { echo "note  $f: baler cannot extract it"; continue; }
		for tool in 7z bsdtar; do
			have $tool || continue
			extract $tool "$f" "$WORK/x.$tool" || continue
			ours=$(find "$WORK/x.baler" -mindepth 1 | wc -l)
			theirs=$(find "$WORK/x.$tool" -mindepth 1 | wc -l)
			if [ "$theirs" = 0 ]; then
				echo "note  $f: $tool extracts nothing"
				continue
			fi
			# Layers: baler peels `x.img.gz` or an RPM down to the files inside, 7-Zip
			# opens one layer at a time (and the reverse happens too).
			if { [ "$ours" = 1 ] || [ "$theirs" = 1 ]; } && [ "$ours" != "$theirs" ]; then
				echo "note  $f: baler and $tool open a different number of layers"
				continue
			fi
			compare "$f: baler vs $tool" "$WORK/x.$tool" "$WORK/x.baler"
		done
	done <"$WORK/extra.list"
fi

echo "differential: $pass agree, $fail differ, $skip skipped"
[ "${KEEP:-0}" = 1 ] || rm -rf "$WORK"
[ "$fail" -eq 0 ]
