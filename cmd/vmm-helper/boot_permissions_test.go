package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNodeAPISocketPermissionProbe(t *testing.T) {
	path := os.Getenv("CELLGLEN_TEST_API_SOCKET")
	if path == "" {
		return
	}
	connection, err := net.DialTimeout("unix", path, time.Second)
	if os.Getenv("CELLGLEN_TEST_API_DENIED") == "1" {
		if err == nil {
			connection.Close()
			t.Fatal("node connected before root handoff")
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		connection.Close()
	}
}

func TestRootOnlyAPISocketBecomesNodeAccessibleOnlyAtHandoff(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root credential/permission regression; no VM required")
	}
	directory, err := os.MkdirTemp("/tmp", "cellglen-api-permission-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	probePath := filepath.Join(directory, "probe")
	copied, err := os.OpenFile(probePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(copied, executable)
	executable.Close()
	copied.Close()
	if copyErr != nil {
		t.Fatal(copyErr)
	}
	probe := func(path string, denied bool) {
		command := exec.Command(probePath, "-test.run=^TestNodeAPISocketPermissionProbe$")
		flag := "0"
		if denied {
			flag = "1"
		}
		command.Env = append(os.Environ(), "CELLGLEN_TEST_API_SOCKET="+path, "CELLGLEN_TEST_API_DENIED="+flag)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("node socket privilege proof failed: %v %s", err, output)
		}
	}
	probe(socket, true)
	if err := os.Chown(socket, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	probe(socket, false)

	// The opposite direction: a slot may connect to the worker-owned
	// listener through its group, without acquiring owner permissions.
	uffd := filepath.Join(directory, "uffd.sock")
	listenUFFD(t, uffd)
	probe(uffd, true)
	pinned, err := absolute(uffd, unix.O_PATH)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	uffdMust(t, setSocketOwnerMode(pinned, 1004, 65534, 0660))
	probe(uffd, false)
	if owner(t, uffd) != 1004 {
		t.Fatal("slot acquired ownership of the UFFD socket")
	}
}

func TestVsockHandoff(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("socket ownership changes require root")
	}
	for _, kind := range []string{"socket", "regular", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root, err := os.Open(shortSocketDir(t))
			uffdMust(t, err)
			defer root.Close()
			dir, err := mkdir(root, "vsock", 0700, 12345, 12345)
			uffdMust(t, err)
			defer dir.Close()
			path := filepath.Join(root.Name(), "vsock", "custom.sock")
			switch kind {
			case "socket":
				listenUFFD(t, path)
				uffdMust(t, os.Chown(path, 12345, 12345))
				uffdMust(t, os.Chmod(path, 0666))
			case "regular":
				uffdMust(t, os.WriteFile(path, nil, 0600))
			case "symlink":
				listenUFFD(t, path+"-target")
				uffdMust(t, os.Symlink("custom.sock-target", path))
			}
			err = (bootSocketOwner{}).handoffVsock(root, "/vsock/custom.sock", 1004, 1005)
			if kind != "socket" {
				if err == nil {
					t.Fatalf("accepted %s", kind)
				}
				return
			}
			uffdMust(t, err)
			var st unix.Stat_t
			uffdMust(t, unix.Stat(path, &st))
			if st.Uid != 1004 || st.Gid != 1005 || st.Mode&0777 != 0600 {
				t.Fatalf("unexpected socket uid:gid/mode %d:%d/%o", st.Uid, st.Gid, st.Mode)
			}
			st, err = statFile(dir)
			uffdMust(t, err)
			if st.Uid != 0 || st.Gid != 0 || st.Mode&0777 != 0755 {
				t.Fatalf("unexpected directory uid:gid/mode %d:%d/%o", st.Uid, st.Gid, st.Mode)
			}
		})
	}
}

func TestNodeHelperRefusesAdministrativePolicyVerb(t *testing.T) {
	previous := os.Args
	defer func() { os.Args = previous }()
	for _, arguments := range [][]string{
		{"vmm-helper", "policy-replace"},
		{"vmm-helper", "policy-replace", "--initial"},
	} {
		os.Args = arguments
		if err := mainErr(); err == nil || !strings.Contains(err.Error(), "unknown verb") {
			t.Fatalf("node sudo target accepted administrator verb: %v", err)
		}
	}
}
