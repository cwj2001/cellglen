// Single-threaded child of vmm-helper. Only the unnamed socket on fd 3
// authorizes a request; every mount source is an inherited detached mount.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

// Linux x86_64 and arm64, including libc toolchains without Linux UAPI headers.
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pivot_root
#ifdef __aarch64__
#define SYS_pivot_root 41
#else
#define SYS_pivot_root 155
#endif
#endif
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_restrict_self 446
#endif
#ifndef PR_SET_MEMORY_MERGE
#define PR_SET_MEMORY_MERGE 67
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef UMOUNT_NOFOLLOW
#define UMOUNT_NOFOLLOW 8
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x04
#endif
#ifndef MOVE_MOUNT_T_EMPTY_PATH
#define MOVE_MOUNT_T_EMPTY_PATH 0x40
#endif
#ifdef __has_include
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif
#ifndef RESOLVE_BENEATH
struct open_how { uint64_t flags, mode, resolve; };
#define RESOLVE_BENEATH 0x08
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif

// VMMJ v2: network byte order, ID and path bytes, optional volumes, optional RO drives,
// optional sharedfs socket fd, optional OOM score adjustment, EOF. The reserved byte must be zero.
// Keep in sync with encodeJailSpecBinary in cmd/vmm-helper/lifecycle.go.
#define JAIL_VERSION 2
#define JAIL_FLAG_UFFD (1U << 0)
#define JAIL_FLAG_MEMORY_MERGE (1U << 1)
#define JAIL_FLAG_VOLUMES (1U << 2)
#define JAIL_FLAG_AIR_GAPPED (1U << 3)
#define JAIL_FLAG_VSOCK (1U << 4)
#define JAIL_FLAG_RO_DRIVES (1U << 5)
#define JAIL_FLAG_DEV_DIR (1U << 6)
#define JAIL_FLAG_SHAREDFS (1U << 7)
#define JAIL_FLAG_OOM_SCORE_ADJ (1U << 8)
#define JAIL_KNOWN_FLAGS (JAIL_FLAG_UFFD | JAIL_FLAG_MEMORY_MERGE | JAIL_FLAG_VOLUMES | \
                          JAIL_FLAG_AIR_GAPPED | JAIL_FLAG_VSOCK | JAIL_FLAG_RO_DRIVES | \
                          JAIL_FLAG_DEV_DIR | JAIL_FLAG_SHAREDFS | JAIL_FLAG_OOM_SCORE_ADJ)
#define MAX_VOLUME_SLOTS 8
#define MAX_RO_DRIVES 2
struct header {
    char magic[4];
    uint8_t version, reserved;
    uint16_t id_len;
    uint32_t flags, path_len, uid;
    uint32_t root, out, disk, binary, kernel, backend, state, netns, devices[4];
};
_Static_assert(sizeof(struct header) == 68, "unexpected VMMJ header size");
_Static_assert(offsetof(struct header, magic) == 0 &&
               offsetof(struct header, version) == 4 &&
               offsetof(struct header, reserved) == 5 &&
               offsetof(struct header, id_len) == 6 &&
               offsetof(struct header, flags) == 8 &&
               offsetof(struct header, path_len) == 12 &&
               offsetof(struct header, uid) == 16, "unexpected VMMJ header offsets");
_Static_assert(offsetof(struct header, root) == 20 &&
               offsetof(struct header, out) == 24 &&
               offsetof(struct header, disk) == 28 &&
               offsetof(struct header, binary) == 32 &&
               offsetof(struct header, kernel) == 36 &&
               offsetof(struct header, backend) == 40 &&
               offsetof(struct header, state) == 44 &&
               offsetof(struct header, netns) == 48 &&
               offsetof(struct header, devices) == 52, "unexpected VMMJ descriptor offsets");

struct jail_spec {
    uid_t uid;
    int uffd, memory_merge, root, out, disk, binary, kernel, backend, state, netns, devices[4];
    int placeholders[MAX_VOLUME_SLOTS], images[MAX_VOLUME_SLOTS];
    int air_gapped, vsock, dev_dir, ro_drives[MAX_RO_DRIVES], sharedfs, oom_score_adj;
    char id[65], root_path[PATH_MAX];
};

static _Noreturn void fail(const char *reason)
{
    dprintf(STDERR_FILENO, "vmm-jailer: %s\n", reason);
    _exit(1);
}

static int check(long result, const char *operation)
{
    if (result < 0) {
        dprintf(STDERR_FILENO, "vmm-jailer: %s: %s\n", operation, strerror(errno));
        _exit(1);
    }
    return (int)result;
}

static void authorize(void)
{
    struct ucred peer;
    struct stat st;
    int type;
    socklen_t len = sizeof(peer);
    if (getsockopt(3, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
        len != sizeof(peer) || peer.uid != 0)
        fail("requires root peer");
    if (fstat(3, &st) || !S_ISSOCK(st.st_mode) || st.st_uid != 0)
        fail("requires root-owned socket");
    len = sizeof(type);
    if (getsockopt(3, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM)
        fail("requires stream socket");
    struct sockaddr_un addr;
    len = sizeof(addr);
    if (getsockname(3, (struct sockaddr *)&addr, &len) ||
        len != sizeof(sa_family_t) || addr.sun_family != AF_UNIX)
        fail("requires unnamed socketpair");
    len = sizeof(addr);
    if (getpeername(3, (struct sockaddr *)&addr, &len) ||
        len != sizeof(sa_family_t) || addr.sun_family != AF_UNIX)
        fail("requires unnamed socketpair");
}

static int read_some(void *dst, size_t len)
{
    ssize_t n;
    do {
        n = read(3, dst, len);
    } while (n < 0 && errno == EINTR);
    return check(n, "read request");
}

static void read_exact(void *dst, size_t len)
{
    char *p = dst;
    while (len) {
        int n = read_some(p, len);
        if (!n)
            fail("truncated request");
        p += n;
        len -= n;
    }
}

static int required_fd(uint32_t wire)
{
    uint32_t fd = ntohl(wire);
    if (fd < 4 || fd > INT32_MAX)
        fail("invalid inherited fd");
    return (int)fd;
}

static void read_spec(struct jail_spec *s)
{
    struct header h;
    read_exact(&h, sizeof(h));
    if (memcmp(h.magic, "VMMJ", 4) || h.version != JAIL_VERSION)
        fail("invalid request header");
    if (h.reserved)
        fail("nonzero request reserved byte");
    uint32_t flags = ntohl(h.flags);
    if (flags & ~JAIL_KNOWN_FLAGS)
        fail("unknown request flags");
    size_t id_len = ntohs(h.id_len), path_len = ntohl(h.path_len);
    if (!id_len || id_len >= sizeof(s->id) || !path_len || path_len >= sizeof(s->root_path))
        fail("invalid request lengths");
    s->uid = ntohl(h.uid);
    if (!s->uid || s->uid == UINT32_MAX) // -1 would leave credentials unchanged
        fail("invalid jail uid");
    s->uffd = !!(flags & JAIL_FLAG_UFFD);
    s->memory_merge = !!(flags & JAIL_FLAG_MEMORY_MERGE);
    s->root = required_fd(h.root);
    s->out = required_fd(h.out);
    s->disk = required_fd(h.disk);
    s->binary = required_fd(h.binary);
    s->kernel = h.state && !h.kernel ? 0 : required_fd(h.kernel);
    s->dev_dir = !!(flags & JAIL_FLAG_DEV_DIR);
    s->air_gapped = !!(flags & JAIL_FLAG_AIR_GAPPED);
    s->vsock = !!(flags & JAIL_FLAG_VSOCK);
    if (s->air_gapped && (!s->vsock || h.devices[1]))
        fail("invalid air-gapped network descriptors");
    // Only a no-NIC child born with CLONE_NEWNET may omit setns.
    s->netns = s->air_gapped && ntohl(h.netns) == UINT32_MAX ? -1 : required_fd(h.netns);
    for (int i = 0; i < 4; ++i) {
        if ((s->dev_dir && i != 0) || (s->air_gapped && i == 1)) {
            if (h.devices[i])
                fail("unexpected inherited device fd");
            s->devices[i] = 0;
        } else {
            s->devices[i] = required_fd(h.devices[i]);
        }
    }
    if ((!h.state && (h.backend || s->uffd)) || (h.state && !h.backend))
        fail("invalid restore descriptors");
    s->state = h.state ? required_fd(h.state) : 0;
    s->backend = h.backend ? required_fd(h.backend) : 0;

    read_exact(s->id, id_len);
    read_exact(s->root_path, path_len);
    if (flags & JAIL_FLAG_VOLUMES) {
        uint32_t placeholders[MAX_VOLUME_SLOTS], images[MAX_VOLUME_SLOTS];
        read_exact(placeholders, sizeof(placeholders));
        read_exact(images, sizeof(images));
        if (!placeholders[0])
            fail("missing placeholder volume");
        for (int i = 0; i < MAX_VOLUME_SLOTS; ++i) {
            if ((placeholders[i] && i && !placeholders[i - 1]) ||
                (images[i] && (!placeholders[i] || !s->state || (i && !images[i - 1]))))
                fail("invalid inherited volume fds");
            s->placeholders[i] = placeholders[i] ? required_fd(placeholders[i]) : 0;
            s->images[i] = images[i] ? required_fd(images[i]) : 0;
        }
    }
    if (flags & JAIL_FLAG_RO_DRIVES) {
        uint32_t drives[MAX_RO_DRIVES];
        read_exact(drives, sizeof(drives));
        s->ro_drives[0] = required_fd(drives[0]);
        s->ro_drives[1] = drives[1] ? required_fd(drives[1]) : 0;
    }
    if (flags & JAIL_FLAG_SHAREDFS) {
        uint32_t socket;
        if (!s->vsock)
            fail("sharedfs requires vsock");
        read_exact(&socket, sizeof(socket));
        s->sharedfs = required_fd(socket);
    }
    if (flags & JAIL_FLAG_OOM_SCORE_ADJ) {
        uint32_t score;
        read_exact(&score, sizeof(score));
        score = ntohl(score);
        if (score > 1000)
            fail("invalid jail oom_score_adj");
        s->oom_score_adj = (int)score;
    }
    char extra;
    if (read_some(&extra, 1))
        fail("trailing request data");
    s->id[id_len] = s->root_path[path_len] = '\0';
    for (size_t i = 0; i < id_len; ++i) {
        char c = s->id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || (i && (c == '-' || c == '_'))))
            fail("invalid jail id");
    }
    if (s->root_path[0] != '/' || memchr(s->root_path, '\0', path_len))
        fail("invalid jail path");
}

static int beneath(int dir, const char *name, int flags, mode_t mode)
{
    struct open_how how = {
        .flags = flags | O_CLOEXEC | O_NOFOLLOW, .mode = mode,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    return check(syscall(SYS_openat2, dir, name, &how, sizeof(how)), name);
}

static int absolute(const char *path)
{
    int dir = check(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC), "open /");
    int fd = beneath(dir, path + 1, O_RDONLY | O_DIRECTORY, 0);
    check(close(dir), "close /");
    return fd;
}

static void attach(int source, int target, const char *name)
{
    check(syscall(SYS_move_mount, source, "", target, "",
                  MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH), name);
    check(close(target), "close mount target");
}

static void jail_dir(int root, const char *name, mode_t mode, uid_t uid)
{
    check(mkdirat(root, name, mode), name);
    int fd = beneath(root, name, O_RDONLY | O_DIRECTORY, 0);
    if (uid)
        check(fchown(fd, uid, uid), name);
    check(close(fd), name);
}

static void jail_file(int root, int source, const char *name)
{
    int fd = beneath(root, name, O_CREAT | O_EXCL | O_RDONLY, 0600);
    attach(source, fd, name);
}

static void jail_devices(int root, const struct jail_spec *s)
{
    check(mkdirat(root, "dev", 0755), "mkdir dev");
    if (s->dev_dir) {
        struct stat st;
        if (s->air_gapped && (fstatat(s->devices[0], "net", &st, AT_SYMLINK_NOFOLLOW) == 0 ||
                              errno != ENOENT))
            fail("unexpected network devices in air-gapped jail");
        attach(s->devices[0], beneath(root, "dev", O_PATH | O_DIRECTORY, 0), "attach dev");
        return;
    }
    jail_file(root, s->devices[0], "dev/kvm");
    if (!s->air_gapped) {
        jail_dir(root, "dev/net", 0755, 0);
        jail_file(root, s->devices[1], "dev/net/tun");
    }
    jail_file(root, s->devices[2], "dev/null");
    jail_file(root, s->devices[3], "dev/urandom");
}

// Linux 6.4+ makes every anonymous mapping a KSM candidate; 6.7+ keeps the
// setting across execve. Kernels without it (or CONFIG_KSM) still boot the VM.
static void merge_memory(const struct jail_spec *s)
{
    if (s->memory_merge && prctl(PR_SET_MEMORY_MERGE, 1UL, 0UL, 0UL, 0UL) &&
        errno != EINVAL && errno != ENOSYS)
        check(-1, "memory_merge");
}

static void set_oom_score_adj(int score)
{
    char self[2];
    if (check(readlink("/proc/self", self, sizeof(self)), "read private proc self") != 1 ||
        self[0] != '1')
        fail("private proc does not identify the jail as PID 1");

    // Host CAP_SYS_RESOURCE is required to set the floor, not merely the score.
    struct { uint32_t version; int32_t pid; } header = {0x20080522 /* capability v3 */, 0};
    struct { uint32_t effective, permitted, inheritable; } caps[2];
    check(syscall(SYS_capget, &header, caps), "read jail capabilities");
    if (!(caps[0].effective & (1U << 24 /* CAP_SYS_RESOURCE */)))
        fail("setting jail oom_score_adj floor requires CAP_SYS_RESOURCE");

    const char path[] = "/proc/1/oom_score_adj";
    char value[8], actual[8];
    int len = check(snprintf(value, sizeof(value), "%d\n", score), "format oom_score_adj");
    int fd = check(open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW), "open oom_score_adj for write");
    ssize_t n;
    do {
        n = write(fd, value, len);
    } while (n < 0 && errno == EINTR);
    check(n, "write oom_score_adj");
    check(close(fd), "close oom_score_adj after write");
    if (n != len)
        fail("short oom_score_adj write");

    fd = check(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), "open oom_score_adj for readback");
    do {
        n = read(fd, actual, sizeof(actual));
    } while (n < 0 && errno == EINTR);
    check(n, "read oom_score_adj");
    check(close(fd), "close oom_score_adj after read");
    if (n != len || memcmp(actual, value, len))
        fail("oom_score_adj readback mismatch");
}

static void enter_jail(const struct jail_spec *s)
{
    if (s->netns != -1)
        check(setns(s->netns, CLONE_NEWNET), "setns");
    check(mount("", "/", "", MS_REC | MS_PRIVATE, ""), "private mounts");
    int dest = absolute(s->root_path);
    struct stat before, target;
    check(fstat(s->root, &before), "stat root mount");
    check(fstat(dest, &target), "stat root target");
    if (before.st_dev != target.st_dev || before.st_ino != target.st_ino)
        fail("jail root identity changed");
    attach(s->root, dest, "attach jail root");
    int root = absolute(s->root_path);
    jail_devices(root, s);
    if (s->vsock) {
        jail_dir(root, "vsock", 0700, s->uid);
        if (s->sharedfs)
            jail_file(root, s->sharedfs, "vsock/vsock.sock_49984");
    }
    jail_dir(root, "run", 0711, s->uid);
    jail_dir(root, "proc", 0555, 0);
    jail_file(root, s->binary, "firecracker");
    if (!s->state)
        jail_file(root, s->kernel, "kernel");
    jail_file(root, s->disk, "rootfs.ext4");
    if (s->placeholders[0]) {
        jail_dir(root, "volumes", 0755, 0);
        jail_dir(root, "attachments", 0755, 0);
        for (int i = 0; i < MAX_VOLUME_SLOTS && s->placeholders[i]; ++i) {
            char name[32];
            check(snprintf(name, sizeof(name), "volumes/vol%d", i), "placeholder path");
            jail_file(root, s->placeholders[i], name);
            if (s->images[i]) {
                check(snprintf(name, sizeof(name), "attachments/vol%d", i), "volume path");
                jail_file(root, s->images[i], name);
            }
        }
    }
    if (s->ro_drives[0]) {
        jail_dir(root, "shared", 0755, 0);
        jail_file(root, s->ro_drives[0], "shared/ro0");
        if (s->ro_drives[1])
            jail_file(root, s->ro_drives[1], "shared/ro1");
    }
    check(mkdirat(root, "out", 0700), "mkdir out");
    int out = beneath(root, "out", O_RDONLY | O_DIRECTORY, 0);
    check(fchmod(out, 0700), "chmod out");
    attach(s->out, out, "attach out");
    if (s->state) {
        jail_dir(root, "restore", 0755, 0);
        jail_file(root, s->state, "restore/snapshot.state");
        jail_file(root, s->backend, s->uffd ? "run/uffd.sock" : "restore/snapshot.mem");
    }
    int proc = beneath(root, "proc", O_PATH | O_DIRECTORY, 0);
    char path[64];
    check(snprintf(path, sizeof(path), "/proc/self/fd/%d", proc), "proc path");
    check(mount("proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, ""), "mount proc");
    check(close(proc), "close proc");
    check(fchdir(root), "chdir root");
    check(syscall(SYS_pivot_root, ".", "."), "pivot_root");
    check(umount2(".", MNT_DETACH), "detach old root");
    check(chdir("/"), "chdir /");
    check(close(root), "close root");
    check(syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_CLOEXEC), "close_range");
    check(setrlimit(RLIMIT_NOFILE, &(struct rlimit){256, 256}), "RLIMIT_NOFILE");
    check(setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}), "RLIMIT_CORE");
    set_oom_score_adj(s->oom_score_adj);
    check(setgroups(0, NULL), "setgroups");
    check(setresgid(s->uid, s->uid, s->uid), "setresgid");
    check(setresuid(s->uid, s->uid, s->uid), "setresuid");
    check(prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL), "no_new_privs");
    if (s->air_gapped && s->netns != -1) {
        // With a shared empty netns, isolate abstract AF_UNIX sockets too.
        // Landlock ABI v6: handled_access_fs, handled_access_net, scoped.
        const uint64_t scope[] = {0, 0, 1 /* LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET */};
        int fd = check(syscall(SYS_landlock_create_ruleset, scope, sizeof(scope), 0), "socket scope");
        check(syscall(SYS_landlock_restrict_self, fd, 0), "restrict socket scope");
        check(close(fd), "close socket scope");
    }
    char *args[] = {"/firecracker", "--api-sock", "/run/api.sock", "--id", (char *)s->id, NULL};
    char *env[] = {"PATH=/", NULL};
    merge_memory(s);
    check(execve(args[0], args, env), "exec firecracker");
}

// VMMV v1: magic, version, operation, slot, flags, EOF. fd 4 is the
// pinned mount namespace; attach also inherits a private mount on fd 5.
enum { VOL_ATTACH = 1, VOL_DETACH = 2, VOL_COLD = 1 };
struct volume_request {
    char magic[4];
    uint8_t version, op, slot, flags;
};
_Static_assert(sizeof(struct volume_request) == 8, "unexpected volume wire layout");

static struct volume_request read_volume_request(void)
{
    struct volume_request r;
    char extra;
    read_exact(&r, sizeof(r));
    if (memcmp(r.magic, "VMMV", 4) || r.version != 1 ||
        (r.op != VOL_ATTACH && r.op != VOL_DETACH) || r.slot >= MAX_VOLUME_SLOTS ||
        (r.flags && (r.op != VOL_ATTACH || r.flags != VOL_COLD)) || read_some(&extra, 1))
        fail("invalid volume request");
    return r;
}

static int volume_dir(const char *path)
{
    int dir = absolute(path);
    struct stat st;
    check(fstat(dir, &st), "stat volume directory");
    if (st.st_uid != 0 || (st.st_mode & 0022))
        fail("untrusted volume directory");
    return dir;
}

static void remove_attachment(int dir, const char *name, const char *path, int placeholder_only)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT)
            return; // Already unlinked, e.g. retry after a lost reply.
        check(-1, "stat attachment");
    }
    if (!S_ISREG(st.st_mode))
        fail("invalid attachment");
    int fd = beneath(dir, name, O_PATH, 0);
    check(fstat(fd, &st), "stat pinned attachment");
    if (!S_ISREG(st.st_mode))
        fail("invalid pinned attachment");
    if (placeholder_only) {
        // Snapshot load also binds an unused slot's one-sector placeholder
        // at /attachments/volN. Never replace an occupied slot.
        int base = volume_dir("/volumes");
        int other = beneath(base, name, O_PATH, 0);
        struct stat blank;
        check(fstat(other, &blank), "stat volume placeholder");
        if (st.st_uid || st.st_size != 512 || st.st_ino != blank.st_ino || st.st_dev != blank.st_dev)
            fail("occupied attachment");
        check(close(other), "close placeholder");
        check(close(base), "close volumes");
    }
    check(close(fd), "close attachment");
    // Only an empty, root-owned target can be left after a prior unmount.
    if (umount2(path, MNT_DETACH | UMOUNT_NOFOLLOW) &&
        (errno != EINVAL || st.st_uid || st.st_size))
        check(-1, "detach volume");
    check(unlinkat(dir, name, 0), "unlink attachment");
}

// Cold boots bind the working image directly over /volumes/volN. Once the
// same image is pinned at /attachments/volN, expose the original root-owned
// jail file as a private sector before the monitor reopens /volumes/volN.
static void cold_placeholder(const char *name, int source)
{
    int dir = volume_dir("/volumes");
    int fd = beneath(dir, name, O_PATH, 0);
    struct stat image, pinned;
    check(fstat(fd, &image), "stat cold volume");
    check(fstat(source, &pinned), "stat mounted image");
    if (!S_ISREG(image.st_mode) || !image.st_uid || !image.st_gid ||
        image.st_dev != pinned.st_dev || image.st_ino != pinned.st_ino)
        fail("cold volume identity changed");
    check(close(fd), "close cold volume");
    char path[32];
    check(snprintf(path, sizeof(path), "/volumes/%s", name), "cold volume path");
    check(umount2(path, MNT_DETACH | UMOUNT_NOFOLLOW), "detach cold volume");
    fd = beneath(dir, name, O_RDWR, 0);
    check(fstat(fd, &pinned), "stat cold placeholder");
    if (!S_ISREG(pinned.st_mode) || pinned.st_uid || pinned.st_nlink != 1 || pinned.st_size)
        fail("invalid cold placeholder");
    check(ftruncate(fd, 512), "size cold placeholder");
    check(fchown(fd, 0, image.st_gid), "own cold placeholder");
    check(fchmod(fd, 0660), "mode cold placeholder");
    check(close(fd), "close cold placeholder");
    check(close(dir), "close volumes");
}

static void live_volume(void)
{
    struct volume_request r = read_volume_request();
    check(close(3), "close request");
    check(setns(4, CLONE_NEWNS), "setns mount");
    check(close(4), "close namespace");
    check(mount("", "/", "", MS_REC | MS_PRIVATE, ""), "private mounts");
    int dir = volume_dir("/attachments");
    char path[] = "/attachments/vol0";
    path[sizeof(path) - 2] += r.slot;
    const char *name = path + sizeof("/attachments/") - 1;
    remove_attachment(dir, name, path, r.op == VOL_ATTACH);
    if (r.op == VOL_ATTACH) {
        int target = beneath(dir, name, O_CREAT | O_EXCL | O_RDONLY, 0600);
        if (syscall(SYS_move_mount, 5, "", target, "",
                    MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) < 0) {
            int saved = errno;
            check(unlinkat(dir, name, 0), "remove unused attachment");
            errno = saved;
            check(-1, "attach volume");
        }
        check(close(target), "close volume target");
        if (r.flags & VOL_COLD)
            cold_placeholder(name, 5);
        check(close(5), "close volume source");
    }
    check(close(dir), "close attachments");
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc != 1)
        fail("unexpected arguments");
    if (geteuid() != 0)
        fail("requires root");
    umask(0022);
    authorize();
    char magic[4];
    ssize_t n;
    do {
        n = recv(3, magic, sizeof(magic), MSG_PEEK | MSG_WAITALL);
    } while (n < 0 && errno == EINTR);
    if (check(n, "peek request") == sizeof(magic) && !memcmp(magic, "VMMV", 4)) {
        live_volume();
        return 0;
    }
    struct jail_spec spec = {0};
    read_spec(&spec); // The parent records durable custody before sending.
    check(close(3), "close request");
    if (getpid() != 1)
        fail("jail requires PID namespace");
    enter_jail(&spec);
    return 1;
}
