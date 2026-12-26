package cli

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const kvmDevicePath = "/dev/kvm"

func readKVMAccessACL() ([]byte, error) {
	const name = "system.posix_acl_access"
	n, err := unix.Getxattr(kvmDevicePath, name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil, nil // no extended ACL; use the inode mode
	}
	if err != nil {
		return nil, err
	}
	raw := make([]byte, n)
	if n == 0 {
		return raw, nil // malformed ACL; distinguish this from an absent xattr
	}
	n, err = unix.Getxattr(kvmDevicePath, name, raw)
	if err != nil {
		return nil, err
	}
	return raw[:n], nil
}

func checkDoctorKVMDevice(lstat func(string) (fileMeta, error)) (fileMeta, doctorCheck) {
	m, err := lstat(kvmDevicePath)
	if err != nil || !m.Exists || !m.IsChar {
		return m, doctorCheck{
			Name:     "kvm",
			Status:   "fail",
			Required: true,
			Detail:   "/dev/kvm character device not found",
			Fix:      "Enable hardware virtualization (KVM) in BIOS/hypervisor and load kvm_intel or kvm_amd",
		}
	}
	return m, doctorCheck{Name: "kvm", Status: "pass", Required: true, Detail: "/dev/kvm character device present"}
}

func checkDoctorKVMJailAccess(m fileMeta, uidBase, slots int, readACL func() ([]byte, error)) doctorCheck {
	check := doctorCheck{Name: "kvm_jail_access", Status: "fail", Required: true}
	first, last := uidBase+1, uidBase+slots
	acl, err := readACL()
	if err != nil {
		check.Detail = fmt.Sprintf("cannot inspect /dev/kvm POSIX access ACL: %v", err)
	} else if denied, err := firstDeniedKVMUID(m, first, last, acl); err != nil {
		check.Detail = err.Error()
	} else if denied != 0 {
		check.Detail = fmt.Sprintf("/dev/kvm lacks R/W access for jailed Firecracker UID %d (configured UID range %d–%d)", denied, first, last)
	} else {
		check.Status = "pass"
		check.Detail = fmt.Sprintf("/dev/kvm permissions grant R/W to jailed Firecracker UIDs %d–%d", first, last)
		return check
	}
	check.Fix = fmt.Sprintf("Run `seq -f 'u:%%.0f:rw' %d %d | sudo setfacl -M - /dev/kvm` and persist the ACL with a local udev rule", first, last)
	return check
}

// Firecracker runs as uidBase+slot, with the same primary GID and no
// supplementary groups. Evaluate the Linux POSIX ACL precedence for that
// identity. An explicitly matched user or group never falls back to other.
func firstDeniedKVMUID(m fileMeta, first, last int, raw []byte) (int, error) {
	const (
		aclVersion = 2
		userObj    = 0x01
		user       = 0x02
		groupObj   = 0x04
		group      = 0x08
		maskTag    = 0x10
		otherTag   = 0x20
		rw         = 0o6
		matched    = 0o10
	)
	owner, owningGroup, other, mask := uint16(m.Mode>>6)&7, uint16(m.Mode>>3)&7, uint16(m.Mode)&7, uint16(7)
	type namedAccess struct{ user, group uint16 }
	var named []namedAccess
	if raw != nil {
		invalid := errors.New("/dev/kvm has an invalid POSIX access ACL")
		// Linux xattr layout: LE32 version, then repeated LE16 tag,
		// LE16 permissions, LE32 qualifier (numeric UID or GID).
		if len(raw) < 4 || (len(raw)-4)%8 != 0 || binary.LittleEndian.Uint32(raw) != aclVersion {
			return 0, invalid
		}
		named = make([]namedAccess, last-first+1)
		var seen uint16
		for entry := raw[4:]; len(entry) != 0; entry = entry[8:] {
			tag, perm := binary.LittleEndian.Uint16(entry), binary.LittleEndian.Uint16(entry[2:])
			if perm > 7 {
				return 0, invalid
			}
			switch tag {
			case userObj:
				owner = perm
			case groupObj:
				owningGroup = perm
			case maskTag:
				mask = perm
			case otherTag:
				other = perm
			case user, group:
				id := binary.LittleEndian.Uint32(entry[4:])
				if id >= uint32(first) && id <= uint32(last) {
					access := &named[int(id)-first]
					if tag == user {
						access.user = perm | matched
					} else {
						access.group = perm | matched
					}
				}
			default:
				return 0, invalid
			}
			seen |= tag
		}
		if base := uint16(userObj | groupObj | otherTag); seen&base != base || seen&(user|group) != 0 && seen&maskTag == 0 {
			return 0, invalid
		}
	}
	for uid := first; uid <= last; uid++ {
		var access namedAccess
		if named != nil {
			access = named[uid-first]
		}
		var allowed bool
		switch {
		case uint32(uid) == m.UID:
			allowed = owner&rw == rw
		case access.user != 0:
			allowed = access.user&mask&rw == rw
		case access.group != 0 || uint32(uid) == m.GID:
			allowed = access.group&mask&rw == rw || uint32(uid) == m.GID && owningGroup&mask&rw == rw
		default:
			allowed = other&rw == rw
		}
		if !allowed {
			return uid, nil
		}
	}
	return 0, nil
}
