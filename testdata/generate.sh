#!/bin/sh
# Regenerates the RPM fixtures in testdata/. Needs rpmbuild, rpmsign and gpg
# (rpm >= 6, which can build both v4 and v6 packages).
#
#   remeta-fixture-*.v4.rpm            rpm v4, unsigned
#   remeta-fixture-*.v4-rsa.rpm        rpm v4, RSA signature (RSA/RSAHEADER tag)
#   remeta-fixture-*.v4-ed25519.rpm    rpm v4, EdDSA signature (DSA/DSAHEADER tag)
#   remeta-fixture-*.v6.rpm            rpm v6, unsigned
#   remeta-fixture-*.v6-ed25519.rpm    rpm v6, EdDSA signature (OPENPGP tag)
#   remeta-fixture-*.v6-rsa.rpm        rpm v6, RSA signature (OPENPGP tag)
#
# The signing keys in testdata/keys are throwaway test keys, generated here
# if missing. Never use them for anything else.
set -eu
cd "$(dirname "$0")"
td=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
if [ ! -f keys/rsa.sec.asc ]; then
	gpg --batch --passphrase '' --quick-gen-key 'rpm-remeta RSA test key <rsa@example.invalid>' rsa2048 sign never
	gpg --batch --passphrase '' --quick-gen-key 'rpm-remeta Ed25519 test key <ed25519@example.invalid>' ed25519 sign never
	gpg --batch --armor --export-secret-keys rsa@example.invalid >keys/rsa.sec.asc
	gpg --batch --armor --export rsa@example.invalid >keys/rsa.pub.asc
	gpg --batch --armor --export-secret-keys ed25519@example.invalid >keys/ed25519.sec.asc
	gpg --batch --armor --export ed25519@example.invalid >keys/ed25519.pub.asc
else
	gpg --batch --import keys/rsa.sec.asc keys/ed25519.sec.asc
fi

export SOURCE_DATE_EPOCH=1763251200 # 2025-11-16
build() { # format suffix
	rpmbuild -bb --quiet \
		--define "_topdir $work/build" \
		--define "_rpmformat $1" \
		--define "_buildhost fixture.example.invalid" \
		--define "use_source_date_epoch_as_buildtime 1" \
		--define "build_mtime_policy clamp_to_source_date_epoch" \
		--define "dist .fx" \
		remeta-fixture.spec
	f=$(ls "$work"/build/RPMS/*/remeta-fixture-*.rpm)
	mv "$f" "$td/$(basename "$f" .rpm).$2.rpm"
}
sign() { # in out uid
	cp "$td/$1" "$td/$2"
	rpmsign --addsign --define "_gpg_name $3" "$td/$2" >/dev/null
}

rm -f remeta-fixture-*.rpm
build 4 v4
build 6 v6
sign remeta-fixture-*.v4.rpm "$(basename remeta-fixture-*.v4.rpm .v4.rpm).v4-rsa.rpm" rsa@example.invalid
sign remeta-fixture-*.v4.rpm "$(basename remeta-fixture-*.v4.rpm .v4.rpm).v4-ed25519.rpm" ed25519@example.invalid
sign remeta-fixture-*.v6.rpm "$(basename remeta-fixture-*.v6.rpm .v6.rpm).v6-ed25519.rpm" ed25519@example.invalid
sign remeta-fixture-*.v6.rpm "$(basename remeta-fixture-*.v6.rpm .v6.rpm).v6-rsa.rpm" rsa@example.invalid
ls -l remeta-fixture-*.rpm
