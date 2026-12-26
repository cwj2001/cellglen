package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestOCIImportLockRespectsLivePoolSize(t *testing.T) {
	s, _ := privateStore(t)
	db := s.PostgresDB()
	// A one-connection pool cannot do the manager read inside the lock.
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := s.WithOCIImportLock(ctx, "single", func() error {
		t.Fatal("entered a reservation without a spare connection")
		return nil
	}); err == nil || ctx.Err() != nil {
		t.Fatalf("expected immediate pool configuration refusal, got %v", err)
	}
	for _, tc := range []struct{ open, holders int }{{2, 1}, {5, 2}, {4, 1}, {16, 4}, {0, 4}} {
		t.Run(fmt.Sprintf("open-%d", tc.open), func(t *testing.T) {
			db.SetMaxOpenConns(tc.open)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			entered := make(chan struct{}, tc.holders)
			release := make(chan struct{})
			finished := make(chan error, tc.holders)
			for i := range tc.holders {
				go func() {
					finished <- s.WithOCIImportLock(ctx, fmt.Sprintf("image-%d", i), func() error {
						entered <- struct{}{}
						select {
						case <-release:
							_, err := s.ListManagedTemplates(ctx)
							return err
						case <-ctx.Done():
							return ctx.Err()
						}
					})
				}()
			}
			for range tc.holders {
				select {
				case <-entered:
				case err := <-finished:
					t.Fatalf("lock not acquired: %v", err)
				case <-ctx.Done():
					t.Fatal("unrelated imports exhausted the pool")
				}
			}
			wait, stop := context.WithTimeout(ctx, 50*time.Millisecond)
			err := s.WithOCIImportLock(wait, "extra", func() error { return errors.New("too many simultaneous advisory transactions") })
			stop()
			close(release)
			for range tc.holders {
				if err := <-finished; err != nil {
					t.Fatalf("reservation starved behind other tag lookups: %v", err)
				}
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("excess lookup did not wait for capacity: %v", err)
			}
		})
	}
}
