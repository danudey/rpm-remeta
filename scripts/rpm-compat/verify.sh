#!/bin/sh
# Checks the packages scripts/rpm-compat/generate.sh made with whatever rpm is
# installed here:
#   - rpmkeys -Kv: every digest OK and, where this rpm can read it, the
#     signature OK (fails on BAD, NOKEY, NOTTRUSTED, NOTFOUND for a digest the
#     package carries);
#   - rpm -qp: NEVRA is what generate.sh asked for;
#   - rpm -i --test: rpm would install it (dependencies not checked).
#
#   verify.sh DIR
#
# Known rpm limits, which are not treated as failures:
#   - rpm < 4.16 cannot verify EdDSA, so an Ed25519 signature in a v4 package
#     reads as BAD there and the package will not install. Checked as such, so
#     this script notices if that ever changes.
#   - rpm < 4.19 ignores the v6 OPENPGP signature tag, so signed v6 packages
#     read as unsigned there.
set -eu
dir=$1
cd "$dir"

ver=$(rpm --version | awk '{print $3}')
ge() { # is rpm >= $1
	[ "$(printf '%s\n%s\n' "$1" "$ver" | sort -V | head -n1)" = "$1" ]
}
echo "rpm $ver"

db=$(mktemp -d)
trap 'rm -rf "$db"' EXIT
rpm --initdb --dbpath "$db"
rpmkeys --dbpath "$db" --import rsa.pub.asc
if ge 4.16; then
	rpmkeys --dbpath "$db" --import ed25519.pub.asc
fi

fail=0
bad() {
	echo "FAIL $f: $*"
	fail=1
}

while read -r f nevra fmt signer; do
	k=$(rpmkeys --dbpath "$db" -Kv "$f" 2>&1) && kok=1 || kok=0
	sig_expected=$signer
	if [ "$fmt" = v6 ] && ! ge 4.19; then
		sig_expected=none
	fi

	if [ "$fmt" = v4 ] && [ "$signer" = ed25519 ] && ! ge 4.16; then
		# Known: this rpm cannot verify EdDSA. Expect exactly that.
		if ! echo "$k" | grep -q 'DSA signature: BAD'; then
			bad "expected rpm $ver to reject the EdDSA signature, got: $k"
		fi
		echo "$k" | grep -v 'DSA signature' | grep -Eq 'BAD|NOTFOUND' && bad "digest check failed: $k"
		echo "ok   $f (EdDSA unsupported by rpm $ver, as expected)"
		continue
	fi

	[ "$kok" = 1 ] || bad "rpmkeys -K failed: $k"
	echo "$k" | grep -Eq 'BAD|NOKEY|NOTTRUSTED' && bad "rpmkeys -K: $k"
	echo "$k" | grep -q 'Header SHA256 digest: OK' || bad "no good header SHA256 digest: $k"
	echo "$k" | grep -q 'Payload SHA256 digest: OK' || bad "no good payload SHA256 digest: $k"
	# rpm >= 6 no longer reports the legacy v4 SHA1/MD5 digests.
	if [ "$fmt" = v4 ] && ! ge 6; then
		echo "$k" | grep -q 'Header SHA1 digest: OK' || bad "no good header SHA1 digest: $k"
		echo "$k" | grep -q 'MD5 digest: OK' || bad "no good MD5 digest: $k"
	fi
	case $sig_expected in
	none) echo "$k" | grep -qi 'signature' && bad "unexpected signature: $k" ;;
	rsa) echo "$k" | grep -qi 'RSA/SHA256 signature, key .*: OK' || bad "no good RSA signature: $k" ;;
	ed25519) echo "$k" | grep -qi 'EdDSA/SHA256 signature, key .*: OK' || bad "no good EdDSA signature: $k" ;;
	esac

	got=$(rpm -qp --dbpath "$db" --qf '%{NAME}-%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}.%{ARCH}' "$f" 2>/dev/null) || true
	[ "$got" = "$nevra" ] || bad "NEVRA: want $nevra, got $got"

	t=$(rpm -i --test --nodeps --dbpath "$db" "$f" 2>&1) || bad "rpm -i --test: $t"
	[ -z "$t" ] || bad "rpm -i --test printed: $t"

	echo "ok   $f"
done <manifest

exit "$fail"
