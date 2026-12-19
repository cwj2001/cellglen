// Static /firecracker payload for TestJailerExecve.
package main

import (
	"fmt"
	"log"
	"os"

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

func main() {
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
	checkFile("/jail-root", "jail-root")
	checkFile("/out/output", "output")
	checkFile("/rootfs.ext4", "disk")
	checkFile("/kernel", "kernel")
	var state, mem string
	if mode != "cold" {
		state = "state"
	}
	if mode == "file" || mode == "volumes" {
		mem = "memory"
	}
	if mode == "volumes" {
		checkFile("/volumes/vol0", "placeholder0")
		checkFile("/volumes/vol1", "placeholder1")
		checkFile("/attachments/vol0", "attached")
	}
	checkFile("/attachments/vol1", "")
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
