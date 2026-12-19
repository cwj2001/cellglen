package firecracker

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// TryNetworkSlot leases a byte of networks.lock for the lifetime of this open
// file description. Unlike a process lock this also excludes other goroutines
// opening the file in the same controller. The caller holds the node flock
// until it has checked or published the durable sandbox ownership record.
func TryNetworkSlot(file *os.File, slot int) (bool, error) {
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0, Start: int64(slot), Len: 1}
	err := unix.FcntlFlock(file.Fd(), unix.F_OFD_SETLK, &lock)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
		return false, nil
	}
	return err == nil, err
}

// ReserveBuildSlot coordinates even a standalone builder with a worker using
// the same jail. Close the returned file only after tearing down the network.
func ReserveBuildSlot(home string, slot int) (*os.File, error) {
	if _, err := SlotPeerAddr(slot); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(home, "networks.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	reserved := false
	defer func() {
		if !reserved {
			file.Close()
		}
	}()
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		return nil, err
	}
	defer unix.Flock(int(file.Fd()), unix.LOCK_UN)
	ok, err := TryNetworkSlot(file, slot)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("network slot leased by another builder")
	}
	dir := filepath.Join(home, "networks")
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if os.IsNotExist(err) { // net-down completed during the scan
			continue
		}
		var network struct {
			Index int `json:"index"`
		}
		if err != nil || json.Unmarshal(data, &network) != nil || network.Index < 1 || network.Index == slot {
			return nil, errors.New("sandbox network slot occupied or ownership unavailable")
		}
	}
	reserved = true
	return file, nil
}
