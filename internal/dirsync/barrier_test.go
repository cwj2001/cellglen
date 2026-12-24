package dirsync

import (
	"errors"
	"testing"
	"testing/synctest"
)

func TestSyncCoversOwnRenameAndSharesOnlyNextBarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b Barrier
		started := make(chan struct{}, 20)
		finish := make(chan error)
		syncDir := func() error {
			started <- struct{}{}
			return <-finish
		}
		publish := func(n int) chan error {
			results := make(chan error, n)
			for range n {
				go func() { results <- b.Sync(syncDir) }()
			}
			synctest.Wait()
			return results
		}
		first := publish(1)
		<-started
		second := publish(16)
		if len(started) != 0 || len(second) != 0 {
			t.Fatal("concurrent sync or premature success")
		}
		finish <- nil
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(started) != 1 || len(second) != 0 {
			t.Fatal("rename accepted on an earlier barrier")
		}
		<-started
		third := publish(2)
		failed := errors.New("fsync failed")
		finish <- failed
		for range 16 {
			if err := <-second; err != failed {
				t.Fatalf("lost covering error: %v", err)
			}
		}
		<-started
		if len(third) != 0 {
			t.Fatal("later rename shared in-flight failure")
		}
		finish <- nil
		for range 2 {
			if err := <-third; err != nil {
				t.Fatal(err)
			}
		}
		if len(started) != 0 {
			t.Fatal("ran more than three barriers")
		}
	})
}
