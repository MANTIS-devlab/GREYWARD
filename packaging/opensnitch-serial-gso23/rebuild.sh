#!/bin/bash
# Fedora 45 isolated builder, no root. All sources relative to this directory.
set -euo pipefail
export GOTOOLCHAIN=local GOMAXPROCS=4 GOPROXY=${GOPROXY:-https://proxy.golang.org}
base=$PWD
sha256sum -c SHA256SUMS
test "${1:-}" && test ! -e "$1"
mkdir -p "$1";cd "$1"
root=$PWD
export HOME=$root PATH=$PATH:$root/go/bin
mkdir daemon-src vendor SOURCES
tar --strip-components=1 -zxf "$base/src.tar.gz" -C daemon-src
patch -p1 -d daemon-src <"$base/serial-verdict.patch"
cd daemon-src/daemon
go mod download
go mod verify
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.26.0
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.0.0
make -C ../proto ../daemon/ui/protocol/ui.pb.go
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$root/SOURCES/opensnitchd" .
cd "$root"
cp daemon-src/LICENSE "$base/serial-verdict.patch" SOURCES/
(umask 022;cd vendor;rpm2cpio "$base/opensnitch-1.8.0-1.x86_64.rpm" | cpio -idmu --quiet './etc/*' './usr/lib/opensnitchd/*' './usr/lib/systemd/*')
tar -C vendor -cf SOURCES/vendor.tar etc usr
rpmbuild -bb --define "_topdir $root" "$base/opensnitch.spec"
mkdir compare
(cd compare;rpm2cpio "$root"/RPMS/x86_64/*.rpm |cpio -idmu --quiet)
cmp SOURCES/opensnitchd compare/usr/bin/opensnitchd
diff -qr vendor/etc compare/etc
diff -qr vendor/usr/lib compare/usr/lib
sha256sum SOURCES/opensnitchd
