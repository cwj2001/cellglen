#!/bin/bash
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
# CI kernels with CONFIG_DEVTMPFS_MOUNT already mount /dev before init.
if ! mountpoint -q /dev; then
    mount -t devtmpfs devtmpfs /dev
fi
mkdir -p /run /tmp /dev/pts /sys/fs/cgroup
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs -o mode=1777 tmpfs /tmp
mkdir -p /dev/shm && mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm
# The envd storage transaction requires an empty root-only staging directory.
mkdir -p /run/platform-storage /dataset
chown 0:0 /run/platform-storage /dataset
chmod 700 /run/platform-storage
chmod 755 /dataset
mount -t devpts devpts /dev/pts
mount -t cgroup2 none /sys/fs/cgroup
ip link set lo up
if [ -e /sys/class/net/eth0 ]; then
    # Capture the IPv4-only baseline without bringing up link-local IPv6.
    if [ -e /proc/sys/net/ipv6/conf/eth0/disable_ipv6 ]; then
        printf '1\n' > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    fi
    ip addr add 172.30.0.2/30 dev eth0
    ip link set eth0 up
    ip route add default via 172.30.0.1
fi
# A pristine template has no slot-bound IPv6 or public DNS. Fresh provisioning
# atomically installs the captured resolver set before launching user workloads;
# deny/no-DNS keeps this fail-fast loopback sink. Restores retain the captured
# resolver file and rebind only the managed static IPv6 address to their new slot.
printf 'options timeout:1 attempts:1 ndots:1\nnameserver 127.0.0.1\n' > /etc/resolv.conf
# Host-local storage is reached via the tap gateway; vmm-helper net-up DNATs
# only allowed ports onward (guestHostAlias). Kept in sync with core.HostAlias.
printf '127.0.0.1 localhost\n::1 localhost\n172.30.0.1 host.cellglen.internal\n' > /etc/hosts
# FUSE support is a template prerequisite, not a best-effort feature.
grep -qw fuse /proc/filesystems
# The pristine snapshot captures guest page cache: warm system CA roots and,
# when s3fs is installed (--with-s3fs), the storage bootstrap toolchain so
# restored VMs start with them resident.
cat /etc/ssl/certs/ca-certificates.crt >/dev/null 2>&1 || true
if [ -x /usr/bin/s3fs ]; then
    /usr/bin/s3fs --version >/dev/null
    cat /usr/bin/s3fs /usr/lib/libcurl.so* /usr/lib/libssl.so* /usr/lib/libcrypto.so* /usr/lib/libcares.so* /usr/lib/libfuse*.so* /usr/lib/libxml2.so* >/dev/null 2>&1 || true
fi
if [ -x /usr/local/bin/cellglen-codeinterp-kernel ]; then
    /usr/local/bin/cellglen-codeinterp-kernel --warmup >/dev/null 2>&1 || true
fi
cat /proc/filesystems > /dev/ttyS0
# A fork can replace these exports on tmpfs while the workload is frozen.
# Non-interactive Bash (including SDK commands) does not read /etc/profile.
export BASH_ENV=/run/cellglen-rollout.sh
set -- /usr/local/bin/envd -isnotfc -port 49983 -cgroup-root /sys/fs/cgroup
if [ -e /dev/vsock ]; then
    # Some kernels expose the device without a usable AF_VSOCK transport.
    "$@" -vsock-port 49983 && exit 0
fi
exec "$@"
