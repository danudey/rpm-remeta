#!/bin/sh
# Builds a set of edited packages from the fixtures in testdata/, for
# scripts/rpm-compat/verify.sh to check with an older rpm (see the rpm-compat
# job in .github/workflows/ci.yml).
#
#   generate.sh RPM_REMETA OUTDIR
#
# Writes OUTDIR/*.rpm, the public test keys, and OUTDIR/manifest: one line per
# package, "FILE NEVRA FORMAT SIGNER", where FORMAT is v4 or v6 and SIGNER is
# none, rsa or ed25519.
set -eu
bin=$1
out=$2
td=$(cd "$(dirname "$0")/../../testdata" && pwd)
mkdir -p "$out"
rm -f "$out"/*.rpm "$out"/manifest
cp "$td"/keys/rsa.pub.asc "$td"/keys/ed25519.pub.asc "$out"/

fixture=remeta-fixture-1.4.2-3.fx.x86_64
# Edits that touch the immutable header: NEVR, self-provides sync, deps,
# i18n strings, optional fields.
edit="--name remeta-compat --epoch 3 --version 2.0 --release 7.fx \
	--summary compat-summary --description compat-description \
	--vendor compat-vendor --url https://example.invalid/compat \
	--add-requires bash --add-requires coreutils>=8 --add-provides compat-virtual=1 \
	--add-conflicts compat-old<2 --add-obsoletes compat-older --unset packager"
nevra=remeta-compat-3:2.0-7.fx.x86_64

emit() { # file nevra format signer, then rpm-remeta args
	f=$1 n=$2 fmt=$3 s=$4
	shift 4
	"$bin" -o "$out/$f" "$@"
	echo "$f $n $fmt $s" >>"$out"/manifest
}

for v in v4 v4-rsa v4-ed25519 v6 v6-rsa v6-ed25519; do
	in="$td/$fixture.$v.rpm"
	fmt=${v%%-*}
	# shellcheck disable=SC2086 # $edit is a word list on purpose
	emit "$v-edit.rpm" "$nevra" "$fmt" none $edit "$in"
	# shellcheck disable=SC2086
	emit "$v-edit-rsa.rpm" "$nevra" "$fmt" rsa $edit --sign-key "$td"/keys/rsa.sec.asc "$in"
	# shellcheck disable=SC2086
	emit "$v-edit-ed25519.rpm" "$nevra" "$fmt" ed25519 $edit --sign-key "$td"/keys/ed25519.sec.asc "$in"
	emit "$v-sign-rsa.rpm" "remeta-fixture-2:1.4.2-3.fx.x86_64" "$fmt" rsa --sign-key "$td"/keys/rsa.sec.asc "$in"
done
emit tiny-edit.rpm tiny2-1.0-1.noarch v6 none --name tiny2 "$td"/tiny-1.0-1.noarch.rpm
cat "$out"/manifest
