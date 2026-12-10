#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Builds the image of the RISC-V VM that dev_tools/run_riscv64_vm_tests.sh
# runs tests in: Debian, from a pinned snapshot of its archive, with its
# backported kernel, as native runs of the tests expect recent Linux
# behavior, and a native C toolchain, as the tests build their guests at run
# time. The image directory gets the kernel (vmlinux), its initramfs
# (initrd.img) and the root file system (root.ext4). As PID 1, the VM runs
# /usr/local/sbin/litebox-vm-init (below), which runs the `run` script of the
# 9p share tagged `job`, records its exit status there as `status`, and
# powers off.
#
# Usage: build_riscv64_vm_image.sh DIR
#
# Needs root through sudo (mmdebstrap installs packages as root),
# mmdebstrap, binfmt_misc running riscv64 programs with a static emulator
# that works inside the image's chroot (qemu-user-static), curl and mke2fs.

set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 DIR" >&2; exit 2; }
image=$1

DEBIAN_SNAPSHOT=https://snapshot.debian.org/archive/debian/20261205T000000Z
DEBIAN_SUITE=trixie
# The trust anchor of the snapshot's signed package lists.
KEYRING_DEB=$DEBIAN_SNAPSHOT/pool/main/d/debian-archive-keyring/debian-archive-keyring_2025.1_all.deb
KEYRING_SHA256=9ea7778e443144ca490668737a8ab22dd3e748bb99e805e22ec055abeb3c7fac
# What the tests run: gcc and ldd (libc6-dev) to build guests, python3 for
# host-side helpers, curl and iperf3 for the broker's network tests, and
# iproute2 to bring up loopback.
PACKAGES=linux-image-riscv64/$DEBIAN_SUITE-backports,initramfs-tools,kmod,iproute2,gcc,libc6-dev,python3,curl,iperf3

# sudo resets PATH.
mmdebstrap=$(command -v mmdebstrap)
work=$(mktemp -d)
cleanup() { sudo rm -rf "$work"; }
trap cleanup EXIT

curl -fsSL --retry 3 -o "$work/keyring.deb" "$KEYRING_DEB"
echo "$KEYRING_SHA256  $work/keyring.deb" | sha256sum --check --quiet
dpkg-deb -x "$work/keyring.deb" "$work/keyring"

cat > "$work/litebox-vm-init" <<'EOF'
#! /bin/bash
# PID 1 of the LiteBox RISC-V test VM (dev_tools/build_riscv64_vm_image.sh).
mountpoint -q /proc || mount -t proc proc /proc
mountpoint -q /sys || mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mountpoint -q /dev/pts || mount -t devpts -o gid=5,mode=620,ptmxmode=666 devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs tmpfs /tmp
ip link set lo up
modprobe -a 9pnet_virtio 9p
mkdir -p /run/job
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 job /run/job
/run/job/run
echo $? > /run/job/status
sync
echo o > /proc/sysrq-trigger
sleep infinity
EOF

sudo "$mmdebstrap" --mode=root --variant=essential --arch=riscv64 \
    --skip=check/qemu \
    --keyring="$work/keyring/usr/share/keyrings/debian-archive-keyring.gpg" \
    --aptopt='Acquire::Check-Valid-Until "false"' \
    --aptopt='Acquire::Retries "5"' \
    --aptopt='Acquire::http::Pipeline-Depth "0"' \
    --aptopt='APT::Install-Recommends "false"' \
    --include="$PACKAGES" \
    --customize-hook="upload $work/litebox-vm-init /usr/local/sbin/litebox-vm-init" \
    --customize-hook='chmod 755 "$1/usr/local/sbin/litebox-vm-init"' \
    "$DEBIAN_SUITE" "$work/root" "deb $DEBIAN_SNAPSHOT $DEBIAN_SUITE main" \
    "deb $DEBIAN_SNAPSHOT $DEBIAN_SUITE-backports main"

mkdir -p "$image"
sudo cp "$work"/root/boot/vmlinux-* "$image/vmlinux"
sudo cp "$work"/root/boot/initrd.img-* "$image/initrd.img"
# Room for what the tests write outside the shares.
size_mib=$(( $(sudo du -sm "$work/root" | cut -f1) + 512 ))
sudo rm -f "$image/root.ext4"
sudo mke2fs -q -t ext4 -L root -d "$work/root" "$image/root.ext4" "${size_mib}M"
sudo chown "$(id -u):$(id -g)" "$image"/{vmlinux,initrd.img,root.ext4}
