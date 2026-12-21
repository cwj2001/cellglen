package worker

import (
	"bytes"
	"math/rand/v2"
	"sync"
	"testing"
)

func TestS3FIFOBasic(t *testing.T) {
	c := NewS3FIFOCache[string](8)
	c.Add("a", []byte("abc"))
	c.Add("b", []byte("def"))
	for _, value := range [][]byte{[]byte("12345"), []byte("1")} {
		c.Add("a", value)
		if got, ok := c.Get("a"); !ok || !bytes.Equal(got, value) || &got[0] != &value[0] {
			t.Fatalf("updated value = %q, hit = %v; want original slice %q", got, ok, value)
		}
		if c.Len() != 2 || c.Bytes() != int64(len(value)+3) {
			t.Fatalf("after update: %d entries, %d bytes", c.Len(), c.Bytes())
		}
	}
	c.Remove("a")
	c.Remove("a")
	if _, ok := c.Get("a"); ok || c.Has("a") || c.Len() != 1 || c.Bytes() != 3 || c.Evictions() != 0 {
		t.Fatalf("after removal: hit = %v, %d entries, %d bytes", ok, c.Len(), c.Bytes())
	}
	c.Add("empty", nil)
	if got, ok := c.Get("empty"); !ok || got != nil || c.Len() != 2 || c.Bytes() != 3 {
		t.Fatal("empty value was not retained as a zero-byte entry")
	}
}

func TestS3FIFORejectsOversized(t *testing.T) {
	for _, limit := range []int64{-1, 0} {
		c := NewS3FIFOCache[int](limit)
		c.Add(1, nil)
		c.Add(2, []byte{2})
		if c.Len() != 0 || c.Bytes() != 0 {
			t.Fatalf("stored entries with budget %d", limit)
		}
	}
	c := NewS3FIFOCache[int](3)
	c.Add(1, []byte("abc"))
	c.Add(2, []byte("abcd"))
	c.Add(1, []byte("abcd"))
	if got, ok := c.Get(1); !ok || string(got) != "abc" || c.Len() != 1 || c.Bytes() != 3 {
		t.Fatalf("oversized add displaced or changed the resident: %q, hit = %v", got, ok)
	}
}

func TestS3FIFOScanResistance(t *testing.T) {
	const capacity, hot = 24, 20
	c := NewS3FIFOCache[int](capacity)
	for i := range hot {
		c.Add(i, []byte{byte(i)})
		c.Get(i)
		c.Get(i)
	}
	for i := range 10 * capacity {
		c.Add(hot+i, []byte{byte(hot + i)})
	}
	for i := range hot {
		if got, ok := c.Get(i); !ok || !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("scan displaced hot key %d", i)
		}
	}
	var survivors int
	for i := range 10 * capacity {
		if _, ok := c.Get(hot + i); ok {
			survivors++
		}
	}
	if survivors != capacity-hot {
		t.Fatalf("%d scan keys survived, want %d", survivors, capacity-hot)
	}
}

func TestS3FIFOGhostAdmission(t *testing.T) {
	c := NewS3FIFOCache[int](4)
	for i := range 9 {
		c.Add(i, []byte{byte(i)})
	}
	if _, ok := c.Get(4); ok {
		t.Fatal("ghost key returned a value")
	}
	c.Remove(3)
	c.Add(4, []byte{44})
	c.Add(0, []byte{0})
	c.Add(3, []byte{3})
	for i := 9; i < 49; i++ {
		c.Add(i, []byte{byte(i)})
	}
	if got, ok := c.Get(4); !ok || !bytes.Equal(got, []byte{44}) {
		t.Fatal("readmitted ghost did not survive the scan")
	}
	for _, key := range []int{0, 3} {
		if _, ok := c.Get(key); ok {
			t.Fatalf("expired or removed ghost %d was admitted to Main", key)
		}
	}
}

func TestS3FIFOMainSecondChances(t *testing.T) {
	c := NewS3FIFOCache[int](2)
	c.Add(0, []byte{0})
	c.Get(0)
	c.Add(1, []byte{1})
	c.Add(2, []byte{2})
	for range 10 {
		c.Get(0)
	}
	for i := 2; i <= 5; i++ {
		c.Get(i)
		c.Add(i+1, []byte{byte(i + 1)})
		if _, ok := c.Get(i); ok != (i == 5) {
			t.Fatalf("unexpected survivor after %d rounds of Main eviction: key %d, hit = %v", i-1, i, ok)
		}
	}
	if _, ok := c.Get(0); ok {
		t.Fatal("Main frequency exceeded three second chances")
	}
}

func TestS3FIFORandomByteBound(t *testing.T) {
	c := NewS3FIFOCache[int](128)
	s3fifoExercise(t, c, 1)
	s3fifoCheckAccounting(t, c)
}

func TestS3FIFOConcurrent(t *testing.T) {
	c := NewS3FIFOCache[int](128)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() { s3fifoExercise(t, c, uint64(i)) })
	}
	wg.Wait()
	s3fifoCheckAccounting(t, c)
}

func s3fifoExercise(t *testing.T, c *S3FIFOCache[int], seed uint64) {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 42))
	for range 2000 {
		key := r.IntN(64)
		switch r.IntN(4) {
		case 0:
			c.Remove(key)
		case 1:
			if got, ok := c.Get(key); ok && (len(got) == 0 || got[0] != byte(key)) {
				t.Errorf("key %d returned %x", key, got)
				return
			}
		default:
			c.Add(key, bytes.Repeat([]byte{byte(key)}, 1+r.IntN(32)))
		}
		if n := c.Bytes(); n < 0 || n > 128 {
			t.Errorf("byte count out of bounds: %d", n)
			return
		}
	}
}

func s3fifoCheckAccounting(t *testing.T, c *S3FIFOCache[int]) {
	t.Helper()
	var entries int
	var size int64
	for key := range 64 {
		if value, ok := c.Get(key); ok {
			entries++
			size += int64(len(value))
		}
	}
	if c.Len() != entries || c.Bytes() != size {
		t.Fatalf("reported %d entries, %d bytes; found %d entries, %d bytes", c.Len(), c.Bytes(), entries, size)
	}
}
