package startup

import (
	"slices"
	"testing"
	"testing/synctest"
)

func TestForSerialAndEmpty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			n, limit int
			want     []int
		}{
			{-1, 4, nil},
			{0, 0, nil},
			{1, 8, []int{0}},
			{3, -1, []int{0, 1, 2}},
			{3, 0, []int{0, 1, 2}},
			{3, 1, []int{0, 1, 2}},
		} {
			var got []int
			For(tc.n, tc.limit, func(i int) { got = append(got, i) })
			if !slices.Equal(got, tc.want) {
				t.Errorf("For(%d, %d) visited %v, want %v", tc.n, tc.limit, got, tc.want)
			}
		}
	})
}

func TestCheckNonpositiveCount(t *testing.T) {
	for _, n := range []int{-1, 0} {
		if err := Check(n, 0, func(i int) error {
			t.Errorf("unexpected check at index %d for count %d", i, n)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
