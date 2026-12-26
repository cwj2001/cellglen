package cli

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	kvmDevicePath      = "/dev/kvm"
	defaultJailUIDBase = 2000000
	defaultJailSlots   = 64
)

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
	assumed := slots == 0
	if assumed {
		uidBase, slots = defaultJailUIDBase, defaultJailSlots
	}
	check := checkKVMAccess(m, uidBase, slots, readACL, nil)
	if assumed {
		check.Status, check.Required = "warn", false
		check.Detail = "No configured jail range; assuming the defaults. " + check.Detail
	}
	return check
}

// Doctor runs as the service account and uses access(2) for that identity.
// Up runs as root, so it must evaluate the service account's UID and groups.
func checkKVMAccess(m fileMeta, uidBase, slots int, readACL func() ([]byte, error), service *upServiceUser) doctorCheck {
	first, last := uidBase+1, uidBase+slots
	check := doctorCheck{Name: "kvm_jail_access", Status: "fail", Required: true}
	acl, err := kvmAccessPermissions(m, readACL)
	switch {
	case err != nil:
		check.Detail = fmt.Sprintf("cannot inspect /dev/kvm POSIX access ACL: %v", err)
	case service != nil && !acl.allowsRW(uint32(service.UID), uint32(service.GID), service.Groups):
		check.Detail = fmt.Sprintf("/dev/kvm lacks R/W access for service UID %d", service.UID)
	default:
		for uid := first; uid <= last; uid++ {
			// Jailed Firecracker has GID == UID and no supplementary groups.
			if !acl.allowsRW(uint32(uid), uint32(uid), nil) {
				check.Detail = fmt.Sprintf("/dev/kvm lacks R/W access for jailed Firecracker UID %d (configured UID range %d–%d)", uid, first, last)
				break
			}
		}
		if check.Detail == "" {
			check.Status = "pass"
			check.Detail = fmt.Sprintf("/dev/kvm permits R/W for jailed Firecracker UIDs %d–%d", first, last)
			if service != nil {
				check.Detail += fmt.Sprintf(" and service UID %d", service.UID)
			}
			return check
		}
	}
	user := "$USER"
	if service != nil {
		user = service.Username
		if !identifier(user) {
			user = fmt.Sprint(service.UID)
		}
	}
	check.Fix = fmt.Sprintf("Run `sudo setfacl -m \"u:%s:rw\" /dev/kvm` and `seq -f 'u:%%.0f:rw' %d %d | sudo setfacl -M - /dev/kvm`; persist these ACLs with a local udev rule", user, first, last)
	return check
}

type kvmPermissions struct {
	uid, gid                  uint32
	owner, group, other, mask uint16
	users, groups             map[uint32]uint16
}

// Linux checks the owner and named user before group membership. A matching
// class that lacks permission cannot fall back to "other". A combined R/W
// check must be satisfied by one matching group entry, after applying the mask.
func (p *kvmPermissions) allowsRW(uid, gid uint32, supplementary []uint32) bool {
	const rw = 0o6
	if uid == p.uid {
		return p.owner&rw == rw
	}
	if perm, ok := p.users[uid]; ok {
		return perm&p.mask&rw == rw
	}
	matched := false
	groupAllows := func(id uint32) bool {
		if id == p.gid {
			matched = true
			if p.group&p.mask&rw == rw {
				return true
			}
		}
		if perm, ok := p.groups[id]; ok {
			matched = true
			return perm&p.mask&rw == rw
		}
		return false
	}
	if groupAllows(gid) {
		return true
	}
	for _, group := range supplementary {
		if groupAllows(group) {
			return true
		}
	}
	return !matched && p.other&rw == rw
}

func kvmAccessPermissions(m fileMeta, readACL func() ([]byte, error)) (kvmPermissions, error) {
	p := kvmPermissions{
		uid: m.UID, gid: m.GID, owner: uint16(m.Mode>>6) & 7,
		group: uint16(m.Mode>>3) & 7, other: uint16(m.Mode) & 7, mask: 7,
	}
	raw, err := readACL()
	if err != nil || raw == nil {
		return p, err
	}
	const (
		aclVersion = 2
		userObj    = 0x01
		user       = 0x02
		groupObj   = 0x04
		group      = 0x08
		maskTag    = 0x10
		otherTag   = 0x20
	)
	invalid := errors.New("invalid POSIX access ACL")
	// Linux xattr layout: LE32 version, then repeated LE16 tag,
	// LE16 permissions, LE32 qualifier (numeric UID or GID).
	if len(raw) < 4 || (len(raw)-4)%8 != 0 || binary.LittleEndian.Uint32(raw) != aclVersion {
		return p, invalid
	}
	var seen uint16
	for entry := raw[4:]; len(entry) != 0; entry = entry[8:] {
		tag, perm := binary.LittleEndian.Uint16(entry), binary.LittleEndian.Uint16(entry[2:])
		if perm > 7 {
			return p, invalid
		}
		switch tag {
		case userObj:
			p.owner = perm
		case groupObj:
			p.group = perm
		case maskTag:
			p.mask = perm
		case otherTag:
			p.other = perm
		case user:
			if p.users == nil {
				p.users = make(map[uint32]uint16)
			}
			p.users[binary.LittleEndian.Uint32(entry[4:])] = perm
		case group:
			if p.groups == nil {
				p.groups = make(map[uint32]uint16)
			}
			p.groups[binary.LittleEndian.Uint32(entry[4:])] = perm
		default:
			return p, invalid
		}
		seen |= tag
	}
	if base := uint16(userObj | groupObj | otherTag); seen&base != base || seen&(user|group) != 0 && seen&maskTag == 0 {
		return p, invalid
	}
	return p, nil
}
