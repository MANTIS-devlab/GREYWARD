#!/usr/bin/env bash
# No external interfaces or host daemon access. Run on a GREYWARD test host.
set -euo pipefail
fixture=$(realpath "$(dirname "$0")/opensnitch-pairs.py")
for n in 16 1;do
  bwrap \
  --unshare-net \
  --unshare-pid \
  --unshare-ipc \
  --unshare-uts \
  --die-with-parent \
  --ro-bind /usr /usr \
  --ro-bind /etc /etc \
  --dev /dev \
  --proc /proc \
  --tmpfs /sys \
  --symlink usr/lib /lib \
  --symlink usr/lib64 /lib64 \
  --symlink usr/bin /bin \
  --symlink usr/sbin /sbin \
  --tmpfs /tmp \
  --tmpfs /run \
  --tmpfs /var \
  --ro-bind "$fixture" /tmp/queue.py \
  --cap-add CAP_NET_ADMIN \
  --cap-add CAP_NET_RAW \
  --clearenv \
  --setenv PATH /usr/bin:/bin \
  --setenv HOME /tmp \
  --setenv LANG C.UTF-8 \
  --chdir /tmp bash -ec '
    ip link set lo up
    ip link add test0 type dummy
    ip link set test0 up
    ip addr add 198.18.0.1/24 dev test0
    mkdir /var/log
    python3 -I /tmp/queue.py "$1"
  ' trial "$n"
done
