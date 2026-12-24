package main

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSharedHostNATProofFences(t *testing.T) {
	key := hostNATKey{dev: 1, ino: 2, bootID: "boot", version: "v1"}
	var cache hostNATCache
	var probeErr, dumpErr error
	gen := uint32(7)
	dumps, probes := 0, 0
	probe := func() (uint32, error) { probes++; return gen, probeErr }
	dump := func() ([]byte, uint32, error) {
		dumps++
		if dumpErr != nil {
			return nil, 0, dumpErr
		}
		return []byte{byte(dumps)}, gen, nil
	}
	observe := func(c *hostNATCache, want int) {
		t.Helper()
		digest, got, err := c.observe(key, probe, dump)
		if !errors.Is(err, dumpErr) || dumps != want || err == nil && (got != gen || !bytes.Equal(digest, []byte{byte(want)})) {
			t.Fatalf("gen=%d digest=%x dumps=%d want=%d err=%v", got, digest, dumps, want, err)
		}
	}
	observe(&cache, 1)
	observe(&cache, 1)
	if probes != 1 {
		t.Fatal("reused static projection without a generation proof")
	}
	gen++
	observe(&cache, 2)
	probeErr = errNFTUnavailable
	observe(&cache, 3)
	dumpErr = errNFTMismatch
	observe(&cache, 4)
	probeErr, dumpErr = nil, nil
	observe(&cache, 5)
	key.dev++
	observe(&cache, 6)
	key.ino++
	observe(&cache, 7)
	key.bootID = "next"
	observe(&cache, 8)
	key.version = "v2"
	observe(&cache, 9)
	observe(&hostNATCache{}, 10) // policy reload, same kernel generation
}

func TestHostNATBurstUsesOneVerifiedDump(t *testing.T) {
	var cache hostNATCache
	var dumps, probes atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			digest, gen, err := cache.observe(hostNATKey{ino: 1}, func() (uint32, error) {
				probes.Add(1)
				return 23, nil
			}, func() ([]byte, uint32, error) {
				dumps.Add(1)
				return []byte("verified"), 23, nil
			})
			if err != nil || gen != 23 || string(digest) != "verified" {
				t.Errorf("projection: %d %q %v", gen, digest, err)
			}
		})
	}
	wg.Wait()
	if dumps.Load() != 1 || probes.Load() != 63 {
		t.Fatalf("dumps=%d probes=%d", dumps.Load(), probes.Load())
	}
}
