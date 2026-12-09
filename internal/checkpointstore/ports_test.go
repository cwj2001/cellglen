package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"io"
	"os"
	"slices"
	"testing"
)

func TestCapturedPortSpecTwoRoundTripsWithoutChangingOuterArchiveFormat(t *testing.T) {
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	ctx := context.Background()
	archiveBytes := []byte("unchanged native archive format")
	for _, version := range []int{0, 2} {
		spec := forkSpec()
		id := "original-ports"
		expected := []int{core.EnvdPort}
		if version == 2 {
			id = "captured-ports"
			spec.Version = 2
			spec.GuestPorts = []int{8080, core.EnvdPort}
			expected = spec.GuestPorts
		}
		before, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := store.Publish(ctx, id, privateArchive(t, archiveBytes), spec)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.Version != 1 {
			t.Fatal("declarations changed outer receipt format")
		}
		descriptor, err := store.Inspect(ctx, receipt)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(descriptor.GuestPorts, expected) {
			t.Fatal("authenticated descriptor changed captured declarations")
		}
		descriptor.GuestPorts[0] = 1234
		again, err := store.Inspect(ctx, receipt)
		if err != nil || !slices.Equal(again.GuestPorts, expected) {
			t.Fatal("descriptor leaked mutable declaration custody")
		}
		bundle, err := store.Materialize(ctx, receipt, privateDestination(t))
		if err != nil {
			t.Fatal(err)
		}
		defer bundle.Close()
		after, err := json.Marshal(bundle.Spec)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("portable capture canonical bytes changed")
		}
		file, err := bundle.NativeArchive()
		if err != nil {
			t.Fatal(err)
		}
		materialized, err := io.ReadAll(io.NewSectionReader(file, 0, int64(len(archiveBytes))+1))
		if err != nil || !bytes.Equal(materialized, archiveBytes) {
			t.Fatal("port declarations changed native archive bytes")
		}
		if err = bundle.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPortSpecRejectsMixedFutureAndNoncanonicalSetsBeforePublication(t *testing.T) {
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	archive := privateArchive(t, []byte("native"))
	cases := []struct {
		version int
		ports   []int
	}{
		{1, nil}, {5, []int{core.EnvdPort}}, {0, []int{core.EnvdPort}}, {2, nil}, {2, []int{8080}},
		{2, []int{core.EnvdPort, 8080}}, {2, []int{8080, 8080, core.EnvdPort}}, {2, []int{0, core.EnvdPort}}, {2, []int{core.EnvdPort, 65536}},
	}
	for _, test := range cases {
		spec := forkSpec()
		spec.Version, spec.GuestPorts = test.version, test.ports
		if _, err := store.Publish(context.Background(), "invalid-declarations", archive, spec); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid captured set reached publication: %v", err)
		}
		encoded, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ForkSpec
		if !errors.Is(json.Unmarshal(encoded, &decoded), ErrCorrupt) {
			t.Fatal("private persisted spec accepted mixed or invalid declaration format")
		}
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.objects) != 0 {
		t.Fatal("rejected declarations published immutable content")
	}
}

func TestAuthenticatedFuturePortSpecRejectsBeforeArchiveMaterialization(t *testing.T) {
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	ctx := context.Background()
	receipt, err := store.Publish(ctx, "future-private-spec", privateArchive(t, []byte("native")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	// Authenticate a deliberately unsupported specification all the way through
	// object and manifest digests; rejection must come from its private codec.
	future := forkSpec()
	future.Version = 5
	future.GuestPorts = []int{8080, core.EnvdPort}
	raw, err := json.Marshal(future)
	if err != nil {
		t.Fatal(err)
	}
	fixture.mu.Lock()
	var m manifest
	err = json.Unmarshal(fixture.objects[store.key("manifests", receipt.ID)], &m)
	if err != nil {
		fixture.mu.Unlock()
		t.Fatal(err)
	}
	m.Spec = objectRef{SHA256: digest(raw), Bytes: int64(len(raw))}
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		fixture.mu.Unlock()
		t.Fatal(err)
	}
	fixture.objects[store.key("specs", m.Spec.SHA256)] = raw
	fixture.objects[store.key("manifests", receipt.ID)] = manifestBytes
	receipt.ManifestSHA256 = digest(manifestBytes)
	fixture.mu.Unlock()
	if _, err = store.Inspect(ctx, receipt); !errors.Is(err, ErrCorrupt) {
		t.Fatal("authenticated future spec acquired an inspection projection")
	}
	parent := privateDestination(t)
	if _, err = store.Materialize(ctx, receipt, parent); !errors.Is(err, ErrCorrupt) {
		t.Fatal("authenticated future spec materialized an archive")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("future spec created archive custody before rejection")
	}
}
