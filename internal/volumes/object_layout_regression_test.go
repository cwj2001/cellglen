package volumes

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObjectDefaultChunkSizeBoundaries(t *testing.T) {
	// Fail after persisting the first chunk of a sparse image. Its key proves
	// the actual provisioning layout without hashing the entire large volume.
	formatter := filepath.Join(t.TempDir(), "format")
	requireOK(t, os.WriteFile(formatter, []byte("#!/bin/sh\nprintf x >&3\n"), 0700))
	for _, tc := range []struct{ size, want int64 }{
		{16 << 30, 256 << 10}, {16<<30 + mib, mib},
		{64 << 30, mib}, {64<<30 + mib, 4 * mib},
		{MaxVolumeSizeMiB * mib, 4 * mib},
	} {
		client := &provisionFailureObjects{MemoryObjectClient: NewMemoryObjectClient(), failSuffix: ".zst"}
		d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client, ScratchDir: t.TempDir(), MkfsBinary: formatter})
		requireOK(t, err)
		v := Volume{ID: "tiered", SizeMiB: tc.size / mib}
		requireError(t, d.Provision(t.Context(), v), context.DeadlineExceeded)
		chunk := make([]byte, tc.want)
		chunk[0] = 'x'
		if _, err := client.StatObject(t.Context(), d.prefix(v.ID)+"chunks/"+shaHex(chunk)+".zst"); err != nil {
			t.Fatalf("expected %d-byte chunk for %d MiB: %v", tc.want, v.SizeMiB, err)
		}
	}
}

func TestObjectProvisionChunkSize(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured int64
		want       int64
	}{
		{"auto", 0, 256 << 10},
		{"explicit", 4096, 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{
				Client: NewMemoryObjectClient(), ScratchDir: t.TempDir(), SkipFormat: true, ChunkSize: tc.configured,
			})
			requireOK(t, err)
			m, _ := testManager(t, openTestSQLite(t), d)
			managed := createTestVolume(t, m)
			direct := testImage()
			requireOK(t, d.Provision(ctx, direct))
			for _, v := range []Volume{managed, direct} {
				head, _, err := d.readHead(ctx, v.ID)
				requireOK(t, err)
				manifest, err := d.readManifest(ctx, head)
				requireOK(t, err)
				if manifest.ChunkSize != tc.want {
					t.Fatalf("volume %q chunk size = %d, want %d", v.ID, manifest.ChunkSize, tc.want)
				}
			}
		})
	}
}

func layoutFixture(t *testing.T, d *ObjectStoreDriver, m VolumeManifest) *objectPublication {
	t.Helper()
	data, err := json.Marshal(m)
	requireOK(t, err)
	return &objectPublication{manifest: data, head: VolumeHead{
		Version: m.Version, VolumeID: m.VolumeID, FenceToken: m.FenceToken, Generation: m.Generation,
		SizeBytes: m.SizeBytes, ImageSHA256: m.ImageSHA256, UpdatedAt: m.CreatedAt,
		ManifestKey: manifestKey(d.prefix(m.VolumeID), m.FenceToken, m.Generation), ManifestSHA256: shaHex(data),
	}}
}

func TestBrokeredPublicationUsesAuthenticatedParentChunkSize(t *testing.T) {
	const legacy = 256 << 10
	for _, tc := range []struct {
		name                            string
		sizeMiB, configured, base, next int64
		badParent, reject               bool
	}{
		{"automatic-medium", 16*1024 + 1, 0, mib, mib, false, false},
		{"automatic-large", 64*1024 + 1, 0, 4 * mib, 4 * mib, false, false},
		{"legacy-promotion", MaxVolumeSizeMiB, 0, legacy, 4 * mib, false, false},
		{"legacy-writer", MaxVolumeSizeMiB, 0, legacy, legacy, false, false},
		{"explicit-accepts-parent", MaxVolumeSizeMiB, legacy, 4 * mib, 4 * mib, false, false},
		{"explicit-no-promotion", MaxVolumeSizeMiB, legacy, legacy, 4 * mib, false, true},
		{"wrong-tier", MaxVolumeSizeMiB, 0, legacy, mib, false, true},
		{"downgrade", MaxVolumeSizeMiB, 0, 4 * mib, legacy, false, true},
		{"unauthenticated-parent", MaxVolumeSizeMiB, 0, legacy, 4 * mib, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := openTestSQLite(t)
			catalog, now := testManager(t, store, nil)
			v, err := catalog.Create(ctx, VolumeSpec{ID: "project", Name: "project", SizeMiB: tc.sizeMiB})
			requireOK(t, err)
			_, lease, err := catalog.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"})
			requireOK(t, err)
			client := NewMemoryObjectClient()
			d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client, ChunkSize: tc.configured})
			requireOK(t, err)
			broker, _ := testManager(t, store, d)
			manifest := VolumeManifest{Version: 1, VolumeID: v.ID, Generation: 1, SizeBytes: tc.sizeMiB * mib,
				ChunkSize: tc.base, ImageSHA256: shaHex(nil), CreatedAt: *now}
			parent := layoutFixture(t, d, manifest)
			if tc.badParent {
				// The parent is well-formed but its digest does not match the head.
				parent.head.ManifestSHA256 = strings.Repeat("f", 64)
			}
			requireOK(t, d.putManifest(ctx, parent, false))
			requireOK(t, d.putHead(ctx, parent.head, ""))
			_, etag, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			manifest.FenceToken, manifest.Generation, manifest.ParentManifestKey = lease.FenceToken, 2, parent.head.ManifestKey
			manifest.ChunkSize = tc.next
			candidate := layoutFixture(t, d, manifest)
			requireOK(t, d.putManifest(ctx, candidate, false))

			err = broker.PublishHead(ctx, lease.NodeID, v.ID, lease.SandboxID, lease.FenceToken, HeadPublication{
				ExpectedHeadETag: etag, BaseGeneration: parent.head.Generation,
				ManifestSHA256: candidate.head.ManifestSHA256, ImageSHA256: candidate.head.ImageSHA256,
			})
			want := candidate.head
			if tc.reject {
				requireError(t, err, ErrCorrupt)
				want = parent.head
			} else {
				requireOK(t, err)
			}
			head, _, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			if head != want {
				t.Fatalf("published head = %+v, want %+v", head, want)
			}
		})
	}
}

func TestObjectManifestAbove32MiBRoundTrip(t *testing.T) {
	ctx := t.Context()
	// Use long, legal S3 keys to cross the old byte cap with fewer descriptors.
	d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{
		Client: NewMemoryObjectClient(), Prefix: strings.Repeat("p", 880),
	})
	requireOK(t, err)
	const chunks = 32 * 1024
	const chunkSize = 4 * mib
	digest := shaHex(nil)
	m := VolumeManifest{Version: 1, VolumeID: "big", Generation: 1, SizeBytes: chunks * chunkSize,
		ChunkSize: chunkSize, ImageSHA256: digest, CreatedAt: time.Unix(1, 0).UTC(), Chunks: make([]ChunkDescriptor, chunks)}
	blob := d.prefix(m.VolumeID) + "chunks/" + digest + ".zst"
	for i := range m.Chunks {
		m.Chunks[i] = ChunkDescriptor{Index: int64(i), RawSHA256: digest, RawBytes: chunkSize, CompressedBytes: 1024, BlobKey: blob}
	}
	p := layoutFixture(t, d, m)
	if len(p.manifest) <= 32*mib {
		t.Fatalf("fixture only contains %d bytes", len(p.manifest))
	}
	requireOK(t, d.putManifest(ctx, p, false))
	requireOK(t, d.putHead(ctx, p.head, ""))
	head, _, err := d.readHead(ctx, m.VolumeID)
	requireOK(t, err)
	got, err := d.readManifest(ctx, head)
	requireOK(t, err)
	if got.ImageSHA256 != m.ImageSHA256 || len(got.Chunks) != len(m.Chunks) || got.Chunks[chunks-1] != m.Chunks[chunks-1] {
		t.Fatal("large manifest did not round-trip")
	}
}

func TestObjectPromotesLegacyStageAndKeepsPreparedRetry(t *testing.T) {
	for _, mode := range []string{"fresh", "recovered before preparation", "recovered legacy preparation", "changed legacy preparation"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			client := NewMemoryObjectClient()
			store := openTestSQLite(t)
			// A smaller valid legacy layout exercises real rechunking without
			// hashing tens of GiB. The broker tests cover both large capacity tiers.
			const legacy = 4096
			legacyDriver, err := NewObjectStoreDriver(ObjectStoreDriverConfig{
				Client: client, Prefix: "test", ScratchDir: t.TempDir(), SkipFormat: true, ChunkSize: legacy,
			})
			requireOK(t, err)
			oldManager, _ := testManager(t, store, legacyDriver)
			v := createTestVolume(t, oldManager)
			_, lease, err := oldManager.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"})
			requireOK(t, err)
			d := objectForTest(t, client)
			m, _ := testManager(t, store, d)
			const data = "dirty data survives rechunking"
			const offset = 2 * legacy
			var staged *StagedVolume
			var prepared ObjectManifestRef
			interrupt := func(ref ObjectManifestRef) error {
				prepared = ref
				return io.ErrUnexpectedEOF
			}
			if mode == "fresh" {
				staged = stageImage(t, d, v, lease.FenceToken)
				writeBlock(t, staged, offset, data)
				_, err = m.CommitStage(ctx, staged, interrupt)
				requireError(t, err, io.ErrUnexpectedEOF)
				// The already uploaded generation, not a reread of the current
				// working file, must be used after an interrupted callback.
				writeBlock(t, staged, offset, "do not prepare again")
			} else {
				oldStage := stageImage(t, legacyDriver, v, lease.FenceToken)
				writeBlock(t, oldStage, offset, data)
				if mode != "recovered before preparation" {
					_, err = oldManager.CommitStage(ctx, oldStage, interrupt)
					requireError(t, err, io.ErrUnexpectedEOF)
				}
				requireOK(t, oldStage.Close())
				staged, err = m.RecoverStage(ctx, lease, filepath.Dir(oldStage.HostPath))
				requireOK(t, err)
				if staged == nil {
					t.Fatal("recover did not reopen the pending stage")
				}
				if mode == "changed legacy preparation" {
					writeBlock(t, staged, offset, "different data")
				}
			}
			defer staged.Release()
			ref, err := m.CommitStage(ctx, staged, nil)
			head, _, readErr := d.readHead(ctx, v.ID)
			requireOK(t, readErr)
			if mode == "changed legacy preparation" {
				requireError(t, err, ErrPreconditionFailed)
				if head.Generation != 1 {
					t.Fatalf("conflicting retry advanced head: %+v", head)
				}
				return
			}
			requireOK(t, err)
			if (prepared != (ObjectManifestRef{}) && ref != prepared) || ref != head.objectRef() || head.Generation != 2 {
				t.Fatalf("published wrong generation: prepared %+v, commit %+v, head %+v", prepared, ref, head)
			}
			manifest, err := d.readManifest(ctx, head)
			requireOK(t, err)
			want := int64(256 << 10)
			if mode == "recovered legacy preparation" {
				want = legacy
			}
			if manifest.ChunkSize != want || len(manifest.Chunks) != 1 || manifest.Chunks[0].Index != offset/want {
				t.Fatalf("manifest did not use the expected layout: %+v", manifest)
			}
			checkBlock(t, stageImage(t, d, v, lease.FenceToken), offset, data)
		})
	}
}
