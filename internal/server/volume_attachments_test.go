package server

import (
	"errors"
	"strconv"
	"testing"

	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestValidateVolumeAttachments(t *testing.T) {
	var mounts []VolumeAttachment
	for i := range 9 {
		id := "vol" + strconv.Itoa(i)
		mounts = append(mounts, VolumeAttachment{id, "/mnt/" + id})
	}
	for _, tc := range []struct {
		name   string
		mounts []VolumeAttachment
		valid  bool
	}{
		{"none", nil, true}, {"eight", mounts[:8], true}, {"nine", mounts, false},
		{"siblings", []VolumeAttachment{{"a", "/mnt/data"}, {"b", "/mnt/data2"}}, true},
		{"duplicate ID", []VolumeAttachment{{"a", "/data"}, {"a", "/workspace"}}, false},
		{"duplicate path", []VolumeAttachment{{"a", "/data"}, {"b", "/data"}}, false},
		{"nested", []VolumeAttachment{{"a", "/data"}, {"b", "/data/x"}}, false},
		{"reverse nested", []VolumeAttachment{{"b", "/data/x/y"}, {"a", "/data"}}, false},
		{"invalid ID", []VolumeAttachment{{"", "/workspace"}}, false},
		{"home", []VolumeAttachment{{"a", "/home"}}, false}, {"app", []VolumeAttachment{{"a", "/app"}}, false},
		{"traversal", []VolumeAttachment{{"a", "/mnt/../data"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateVolumeAttachments(tc.mounts)
			if (err == nil) != tc.valid || err != nil && !errors.Is(err, volumes.ErrInvalidInput) {
				t.Fatalf("valid=%t, got %v", tc.valid, err)
			}
		})
	}
	// /data2 is not an allowed root, but is also not a child of /data.
	if volumePathsOverlap("/data", "/data2") {
		t.Error("partial path segment counted as an overlap")
	}
}
