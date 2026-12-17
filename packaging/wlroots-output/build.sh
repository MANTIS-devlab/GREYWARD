#!/usr/bin/env bash
# Temporary Fedora 45 backport. Prefer the distribution build once it
# includes 0866c182e3e3aaa5afc347471ce0ec8a4f8d1253 (wlroots 0.20.3).
# Run unprivileged in a Fedora 45 RPM builder. No downloads or installation.
set -euo pipefail
export LC_ALL=C
[[ $# == 3 && $EUID != 0 && ! -e $3 ]] || {
    echo 'Usage (non-root): build.sh FEDORA_SIGNED_SRPM UPSTREAM_PATCH NEW_TOPDIR' >&2
    exit 2
}
umask 022
mkdir -m 700 -- "$3"
top=$(realpath -- "$3")
mkdir "$top"/{SOURCES,SPECS,BUILD,BUILDROOT,RPMS,SRPMS}
cp -- "$1" "$top/fedora.src.rpm"
cp -- "$2" "$top/SOURCES/per-client-modes.patch"
cd "$top"
sha256sum --strict -c <<'HASHES'
9efeb6fdd66c6ef036993a3b408323084f088fcd3690f6548b7fa09a379c1e09  fedora.src.rpm
567fd830f4c15ef0e4bf0099fbffe5b4206dba77399e35695e628ea852fbc787  SOURCES/per-client-modes.patch
HASHES
rpmkeys --checksig fedora.src.rpm
rpm2cpio fedora.src.rpm | (cd SOURCES && cpio -id --quiet --no-absolute-filenames)
# Keep Fedora's source signature, hardening, enabled backends and tests.
# A later Fedora release takes precedence without a version lock.
sed -e '/^Release:/s/$/.greyward.1/' \
    -e '/^Patch: .*Revert-layer-shell/a Patch:          per-client-modes.patch' \
    SOURCES/wlroots.spec > SPECS/wlroots.spec
grep -qx 'Patch:          per-client-modes.patch' SPECS/wlroots.spec
rpmbuild -ba --define "_topdir $top" --define "_smp_build_ncpus 3" SPECS/wlroots.spec
