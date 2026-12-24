# OpenSnitch 1.8.0 for Cicada 0.6.3

With a single verdict worker, handing grouped packets to a second queue could delay a decision by one second. The [patch](serial-verdict.patch) keeps the single-worker path synchronous. It leaves the multi-worker path, rule selection and vendor eBPF programs intact.

## Rebuild in isolation

Use a clean Fedora 45 builder without signing keys. The build used Go 1.27.5, GCC 16.2.1, protoc 33.5, pkg-config, libnetfilter_queue-devel, libnfnetlink-devel, libmnl-devel, make, patch, cpio, tar and rpm-build.

1. Copy this directory into a disposable workspace. Save the [pinned source archive](https://codeload.github.com/evilsocket/opensnitch/tar.gz/b404c4c6316760fa7bc415509d3f8d747f7dc9cc) as `src.tar.gz` and the [upstream RPM](https://github.com/evilsocket/opensnitch/releases/download/v1.8.0/opensnitch-1.8.0-1.x86_64.rpm) under its original name.
2. Run `sha256sum -c SHA256SUMS`, then `bash rebuild.sh "$PWD/build"` with a fresh output directory. The script verifies Go dependencies and compares the vendor service files, configuration and eBPF objects after packaging.
3. Recheck single-worker UDP segmentation, DNS, VPN and firewall allow and deny decisions in an isolated system. A fresh build requires its own signature and digest. [Release pins](../../environment/production/external-rpms-fedora45.txt) identify the original media inputs.

Reassess the patch on every upstream upgrade. [Network protection](../../docs/security-context/OPENSNITCH.md) describes the control plane.
