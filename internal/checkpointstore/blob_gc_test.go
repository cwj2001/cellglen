package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

func blobTestLease(t *testing.T, expires time.Time) []byte {
	t.Helper()
	data, err := json.Marshal(gcLease{Holder: "other-node", ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBlobSweepFencesArchiveAndSpecDeletion(t *testing.T) {
	for _, kind := range []string{"archives", "specs"} {
		for _, mode := range []string{"stale", "busy", "at-cutoff", "replaced-in-lease", "delete-race", "missing", "invalid-etag"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				f := newS3Fixture(t)
				s := f.open(t)
				data := []byte("orphan immutable object")
				sha := digest(data)
				key := s.key(kind, sha)
				leaseKey := s.key("gc", "range-"+sha[62:]+".json")
				now := time.Now().UTC().Truncate(time.Second)
				cutoff := now.Add(-DefaultGCGracePeriod)
				old := cutoff.Add(-time.Hour)
				other := blobTestLease(t, now.Add(time.Hour))

				var heads, attempts int
				var deleteETag string
				var unleased bool
				f.mu.Lock()
				f.putObject(key, data)
				f.lastMod[key] = old
				originalETag := f.quotedETag(key)
				if mode == "busy" {
					f.putObject(leaseKey, other)
				}
				if mode == "invalid-etag" {
					f.etag[key] = "*"
				}
				f.beforeObjectRequest = func(r *http.Request, target string) {
					f.mu.Lock()
					defer f.mu.Unlock()
					switch {
					case target == leaseKey && r.Method == http.MethodPut && r.Header.Get("If-None-Match") == "*":
						attempts++
						switch mode {
						case "replaced-in-lease":
							f.putObject(key, data)
							f.lastMod[key] = old
						case "missing":
							delete(f.objects, key)
						}
					case target == key && r.Method == http.MethodHead:
						heads++
						if heads == 1 {
							return
						}
						if mode == "at-cutoff" {
							// A peer may refresh with the same ETag. Equality to the cutoff is not old.
							f.lastMod[key] = cutoff
						}
					case target == key && r.Method == http.MethodDelete:
						deleteETag = r.Header.Get("If-Match")
						if mode == "delete-race" {
							f.putObject(key, data)
						}
					default:
						return
					}
					if target == key {
						var lease gcLease
						unleased = unleased || decodeStrict(f.objects[leaseKey], &lease) != nil ||
							lease.Holder == "other-node" || !lease.ExpiresAt.After(time.Now())
					}
				}
				f.mu.Unlock()

				report, err := s.RunGC(t.Context(), GCOptions{Now: func() time.Time { return now }})
				if err != nil {
					t.Fatal(err)
				}
				marked, deleted := report.ReclaimableArchives, report.DeletedArchives
				if kind == "specs" {
					marked, deleted = report.ReclaimableSpecs, report.DeletedSpecs
				}
				wantHeads, wantDeleted, wantETag := 2, 0, ""
				var wantBytes int64
				switch mode {
				case "busy":
					wantHeads = 1
				case "stale":
					wantDeleted, wantBytes, wantETag = 1, int64(len(data)), originalETag
				case "delete-race":
					wantETag = originalETag
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if marked != 1 || deleted != wantDeleted || report.ReclaimedBytes != wantBytes {
					t.Fatalf("wrong GC result: %+v", report)
				}
				if attempts != 1 || heads != wantHeads || deleteETag != wantETag || unleased {
					t.Fatalf("shard attempts=%d, HEADs=%d, DELETE If-Match=%q, request outside shard lease=%v", attempts, heads, deleteETag, unleased)
				}
				var wantObject []byte
				if wantDeleted == 0 && mode != "missing" {
					wantObject = data
				}
				if !bytes.Equal(f.objects[key], wantObject) {
					t.Fatalf("unexpected remaining object: %q", f.objects[key])
				}
			})
		}
	}
}

func TestRefreshImmutableRetriesAndReauthenticatesReplacement(t *testing.T) {
	for _, tc := range []struct {
		kind, mode string
		wantErr    error
		wantVerify int
		wantCopy   bool
	}{
		{kind: "archives", mode: "fresh", wantVerify: 1},
		{kind: "specs", mode: "stale", wantVerify: 1, wantCopy: true},
		{kind: "specs", mode: "same-etag"},
		{kind: "archives", mode: "wrong-content", wantVerify: 1, wantErr: ErrCorrupt},
		{kind: "specs", mode: "wrong-size", wantErr: ErrCorrupt},
		{kind: "archives", mode: "invalid-etag", wantErr: ErrCorrupt},
		{kind: "specs", mode: "missing", wantErr: ErrNotFound},
		{kind: "archives", mode: "replaced-again", wantVerify: 1, wantErr: ErrUnavailable},
	} {
		t.Run(tc.kind+"/"+tc.mode, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			data := []byte("immutable content")
			ref := objectRef{digest(data), int64(len(data))}
			key := s.key(tc.kind, ref.SHA256)
			leaseKey := s.key("gc", "range-"+ref.SHA256[62:]+".json")
			now := time.Now().UTC()
			old := now.Add(-2 * immutableRefreshAge)
			busy, expired := blobTestLease(t, now.Add(time.Hour)), blobTestLease(t, old)

			var attempts, releasedReads, heldReads int
			var copyETag, replacementETag string
			var copyHeld bool
			f.mu.Lock()
			f.putObject(key, data)
			f.lastMod[key] = old
			f.putObject(leaseKey, busy)
			f.beforeObjectRequest = func(r *http.Request, target string) {
				f.mu.Lock()
				defer f.mu.Unlock()
				if target == leaseKey && r.Method == http.MethodPut && r.Header.Get("If-None-Match") == "*" {
					attempts++
					if attempts == 2 {
						// The first attempt saw a live lease; the peer releases just before retry.
						f.putObject(leaseKey, expired)
						switch tc.mode {
						case "same-etag":
							f.lastMod[key] = now
						case "wrong-content":
							f.putObject(key, bytes.Repeat([]byte{'x'}, len(data)))
						case "wrong-size":
							f.putObject(key, []byte("short"))
						case "invalid-etag":
							f.etag[key] = "*"
						case "missing":
							delete(f.objects, key)
						default:
							f.putObject(key, data)
							if tc.mode == "stale" {
								f.lastMod[key] = old
							}
						}
						replacementETag = f.quotedETag(key)
					}
				}
				if target != key {
					return
				}
				var lease gcLease
				held := decodeStrict(f.objects[leaseKey], &lease) == nil && lease.Holder != "other-node" && lease.ExpiresAt.After(time.Now())
				switch r.Method {
				case http.MethodGet:
					if held {
						heldReads++
						if tc.mode == "replaced-again" {
							f.putObject(key, data)
						}
					} else {
						releasedReads++
					}
				case http.MethodPut:
					copyETag, copyHeld = r.Header.Get("X-Amz-Copy-Source-If-Match"), held
				}
			}
			f.mu.Unlock()

			if err := s.verifyImmutable(t.Context(), key, ref, true); !errors.Is(err, tc.wantErr) {
				t.Fatalf("reuse: %v, want %v", err, tc.wantErr)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if attempts != 2 || releasedReads != 1 || heldReads != tc.wantVerify {
				t.Fatalf("shard attempts=%d, GETs outside lease=%d, GETs under lease=%d", attempts, releasedReads, heldReads)
			}
			if tc.wantCopy {
				if !copyHeld || copyETag != replacementETag || !bytes.Equal(f.objects[key], data) || !f.lastMod[key].After(old) {
					t.Fatalf("refresh did not copy the verified version under lease: If-Match=%q", copyETag)
				}
			} else if copyETag != "" || copyHeld {
				t.Fatalf("unexpected copy of a fresh or unverified object: If-Match=%q", copyETag)
			}
		})
	}
}

func TestBlobLeaseRetryStopsOnTimeoutOrCancellation(t *testing.T) {
	for _, mode := range []string{"timeout", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sha := digest([]byte("archive"))
			leaseKey := s.key("gc", "range-"+sha[62:]+".json")
			other := blobTestLease(t, time.Now().Add(time.Hour))
			wait, wantErr := 100*time.Millisecond, ErrGCLeaseHeld
			if mode == "canceled" {
				wait, wantErr = 5*time.Second, context.Canceled
			}
			var attempts int
			f.mu.Lock()
			f.putObject(leaseKey, other)
			f.beforeObjectRequest = func(r *http.Request, target string) {
				if target == leaseKey && r.Method == http.MethodPut {
					f.mu.Lock()
					defer f.mu.Unlock()
					attempts++
					if mode == "canceled" && attempts == 2 {
						cancel()
					}
				}
			}
			f.mu.Unlock()
			_, release, err := s.blobLease(ctx, s.key("specs", sha), wait)
			if release != nil {
				release()
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("contended lease: %v, want %v", err, wantErr)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !bytes.Equal(f.objects[leaseKey], other) || mode == "canceled" && attempts != 2 {
				t.Fatalf("contention touched the other lease or did not retry: attempts=%d", attempts)
			}
		})
	}
}
