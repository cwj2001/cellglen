//go:build !linux

package worker

func ResolveBackingBlockDevice(string) (DeviceID, error) {
	return DeviceID{}, ErrRuntimeIOUnsupported
}

func ApplyDiskIOLimits(int, DeviceID, DiskIOLimits) error {
	return ErrRuntimeIOUnsupported
}

func VerifyDiskIOLimits(int, DeviceID, DiskIOLimits) error {
	return ErrRuntimeIOUnsupported
}

func ClearDiskIOLimits(int, DeviceID) error {
	return ErrRuntimeIOUnsupported
}
