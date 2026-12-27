// Static /firecracker payload for TestJailerExecve.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func checkFile(path, want string) {
	data, err := os.ReadFile(path)
	if want == "" && os.IsNotExist(err) {
		return
	}
	if err != nil || want == "" || string(data) != want {
		log.Fatalf("%s: got %q, %v; want %q", path, data, err, want)
	}
}

func inheritOOMScore(args []string) {
	preflight := len(args) == 1
	skip := func() {
		fmt.Fprintln(os.Stderr, "requires host CAP_SYS_RESOURCE")
		os.Exit(77)
	}
	if preflight {
		header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var caps [2]unix.CapUserData
		if err := unix.Capget(&header, &caps[0]); err != nil {
			log.Fatal(err)
		}
		if caps[0].Effective&(1<<unix.CAP_SYS_RESOURCE) == 0 {
			skip()
		}
	}
	// Change only this child, never the test runner or a host service.
	const path = "/proc/self/oom_score_adj"
	f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		log.Fatal(err)
	}
	want := args[0] + "\n"
	_, writeErr := f.WriteString(want)
	closeErr := f.Close()
	if preflight && errors.Is(writeErr, unix.EACCES) && closeErr == nil {
		skip()
	}
	if err := errors.Join(writeErr, closeErr); err != nil {
		log.Fatal(err)
	}
	checkFile(path, want)
	if !preflight {
		log.Fatal(unix.Exec(args[1], args[1:], os.Environ()))
	}
}

func checkOOMScore(mode string) {
	const path = "/proc/1/oom_score_adj"
	score := 0 // legacy jail specs, with no optional OOM score field
	if requested, ok := strings.CutPrefix(mode, "cold-oom-"); ok {
		var err error
		score, err = strconv.Atoi(strings.TrimSuffix(requested, "-go"))
		if err != nil {
			log.Fatal(err)
		}
	}
	checkFile(path, strconv.Itoa(score)+"\n")
	f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		log.Fatalf("open for OOM floor test: %v", err)
	}
	// Exactly one below must be denied, and the floor itself must remain writable.
	_, writeErr := f.WriteString(strconv.Itoa(score-1) + "\n")
	if !errors.Is(writeErr, unix.EACCES) {
		log.Fatalf("lowering oom_score_adj from %d to %d: got %v, want EACCES", score, score-1, writeErr)
	}
	_, writeErr = f.WriteString(strconv.Itoa(score) + "\n")
	if err := errors.Join(writeErr, f.Close()); err != nil {
		log.Fatalf("writing oom_score_adj at floor %d: %v", score, err)
	}
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "--inherit-oom" {
		inheritOOMScore(os.Args[2:])
		return
	}
	// Runtime-created descriptors are CLOEXEC; none inherited across execve can be.
	for fd := uintptr(3); fd < 256; fd++ {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if err != unix.EBADF && (err != nil || flags&unix.FD_CLOEXEC == 0) {
			log.Fatalf("unexpected fd %d: flags=%d err=%v", fd, flags, err)
		}
	}
	if len(os.Args) != 5 || os.Args[0] != "/firecracker" || os.Args[1] != "--api-sock" || os.Args[2] != "/run/api.sock" || os.Args[3] != "--id" {
		log.Fatalf("unexpected arguments: %q", os.Args)
	}
	if self, err := os.Readlink("/proc/self"); err != nil || self != "1" || os.Getpid() != 1 {
		log.Fatalf("unexpected PID namespace: /proc/self=%q, %v", self, err)
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		log.Fatalf("credentials not dropped: groups=%v, %v", groups, err)
	}
	mode := os.Args[4]
	checkOOMScore(mode)
	checkFile("/jail-root", "jail-root")
	checkFile("/out/output", "output")
	checkFile("/rootfs.ext4", "disk")
	var state, mem string
	airGapped := strings.HasPrefix(mode, "airgap")
	if strings.HasPrefix(mode, "cold") || airGapped {
		checkFile("/kernel", "kernel")
		if _, err := os.Stat("/restore"); !os.IsNotExist(err) {
			log.Fatalf("unexpected cold boot restore directory: %v", err)
		}
	} else {
		checkFile("/kernel", "")
		state = "state"
	}
	for _, path := range []string{"/dev/kvm", "/dev/null", "/dev/urandom", "/dev/net/tun"} {
		if airGapped && path == "/dev/net/tun" {
			continue
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			log.Fatal(err)
		}
		info, err := f.Stat()
		f.Close()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			log.Fatalf("%s is not a character device: %v", path, err)
		}
	}
	if strings.Contains(mode, "-dev") {
		var fs unix.Statfs_t
		const want = unix.ST_RDONLY | unix.ST_NOSUID
		if err := unix.Statfs("/dev", &fs); err != nil || fs.Flags&(want|unix.ST_NODEV) != want {
			log.Fatalf("unexpected /dev flags %#x: %v", fs.Flags, err)
		}
	}
	if strings.HasPrefix(mode, "file") || mode == "volumes" {
		mem = "memory"
	}
	attached := make([]byte, 512)
	copy(attached, "attached")
	placeholder := string(bytes.Repeat([]byte{0}, 512))
	if mode == "volumes" {
		checkFile("/volumes/vol0", placeholder)
		checkFile("/volumes/vol1", placeholder)
		checkFile("/attachments/vol0", string(attached))
		checkFile("/attachments/vol1", placeholder)
		checkFile("/attachments/vol2", strings.Repeat("z", 512))
		checkFile("/attachments/vol3", placeholder)
	} else {
		checkFile("/attachments/vol1", "")
	}
	if airGapped {
		for _, name := range []string{"ro0", "ro1"} {
			path := "/shared/" + name
			checkFile(path, name)
			var fs unix.Statfs_t
			if err := unix.Statfs(path, &fs); err != nil || fs.Flags&unix.ST_RDONLY == 0 {
				log.Fatalf("%s is not mounted read-only: %v", path, err)
			}
		}
		interfaces, err := net.Interfaces()
		if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagUp != 0 {
			log.Fatalf("unexpected air-gapped network interfaces: %v, %v", interfaces, err)
		}
		if _, err := os.Stat("/dev/net"); !os.IsNotExist(err) {
			log.Fatalf("unexpected network devices in jail: %v", err)
		}
		var vsock unix.Stat_t
		if err := unix.Stat("/vsock", &vsock); err != nil || vsock.Mode != unix.S_IFDIR|0700 || int(vsock.Uid) != os.Getuid() || int(vsock.Gid) != os.Getgid() {
			log.Fatalf("missing private vsock directory: %v", err)
		}
		checkFile("/volumes/vol0", string(attached))
		checkFile("/volumes/vol1", placeholder)
		checkFile("/attachments/vol0", "")
	}
	if strings.Contains(mode, "-sharedfs") {
		const path = "/vsock/vsock.sock_49984"
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil || st.Mode != unix.S_IFSOCK|0660 || int(st.Gid) != os.Getgid() || int(st.Uid) == os.Getuid() {
			log.Fatalf("incorrect mounted sharedfs socket: %+v (%v)", st, err)
		}
		connection, err := net.Dial("unix", path)
		if err != nil {
			log.Fatalf("slot cannot connect to sharedfs socket: %v", err)
		}
		connection.Close()
		if err := os.Remove(path); err == nil {
			log.Fatal("slot replaced the mounted sharedfs socket")
		}
	}
	checkFile("/restore/snapshot.state", state)
	checkFile("/restore/snapshot.mem", mem)
	sock, err := os.Stat("/run/uffd.sock")
	if mode == "uffd" {
		if err != nil || sock.Mode()&os.ModeSocket == 0 {
			log.Fatalf("missing UFFD socket: %v", err)
		}
	} else if !os.IsNotExist(err) {
		log.Fatalf("unexpected UFFD socket: %v", err)
	}
	fmt.Printf("%s %d %d", mode, os.Getuid(), os.Getgid())
}
