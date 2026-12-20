package server

import (
	"math"
	"math/rand/v2"
	"testing"
)

func TestP2CSelectEdgeCases(t *testing.T) {
	ineligible := []P2CCandidate{
		{}, {NodeID: "draining", Draining: true}, {NodeID: "overloaded", LoadBps: 10001},
		{NodeID: "invalid", InFlight: -1}, {NodeID: "full", InFlight: 3, MaxInFlight: 3},
		{NodeID: "over-cap", InFlight: 4, MaxInFlight: 3},
	}
	noDraw := func(int) int { t.Fatal("drew a pair with fewer than two eligible nodes"); return 0 }
	for _, candidates := range [][]P2CCandidate{nil, ineligible} {
		if got, ok := SelectP2C(candidates, "", noDraw); ok || got.NodeID != "" {
			t.Fatalf("selected ineligible node %+v", got)
		}
	}
	candidates := append(ineligible, P2CCandidate{NodeID: "only", LoadBps: 10000, InFlight: 1})
	if got, ok := SelectP2C(candidates, "", noDraw); !ok || got.NodeID != "only" {
		t.Fatalf("missed sole eligible node: %+v", got)
	}
	candidates = append(candidates, P2CCandidate{}, P2CCandidate{NodeID: "idle", MaxInFlight: 1})
	for _, draw := range []func(int) int{nil, func(int) int { return 0 }, func(int) int { return math.MinInt }, func(int) int { return math.MaxInt }} {
		if got, ok := SelectP2C(candidates, "", draw); !ok || got.NodeID != "idle" {
			t.Fatalf("did not compare both eligible nodes: %+v", got)
		}
	}
}

func TestP2CSelectTemplateAffinity(t *testing.T) {
	cached := map[string]struct{}{"image": {}}
	warm := P2CCandidate{NodeID: "warm", LoadBps: 1200, CachedTemplates: cached}
	cold := P2CCandidate{NodeID: "cold"}
	check := func(a, b P2CCandidate, templateID, want string) {
		t.Helper()
		got, ok := SelectP2C([]P2CCandidate{a, b}, templateID, func(int) int { return 0 })
		if !ok || got.NodeID != want {
			t.Fatalf("template %q: got %q, want %q for %+v vs %+v", templateID, got.NodeID, want, a, b)
		}
	}
	check(cold, warm, "image", "warm")
	check(warm, cold, "other", "cold")
	check(warm, P2CCandidate{NodeID: "lighter", LoadBps: 100, CachedTemplates: cached}, "image", "lighter")
	busy := warm
	busy.LoadBps = 9000
	check(busy, cold, "image", "cold")
	busy = warm
	busy.InFlight = 2
	check(busy, cold, "image", "cold")
	busy = warm
	busy.BurstPenaltyBps = 400
	check(busy, cold, "image", "cold")
	busy.BurstPenaltyBps = math.MaxUint64
	check(busy, cold, "image", "cold")
	warm.CachedTemplates = nil
	warm.HasTemplate = func(id string) bool { return id == "image" || id == "" }
	check(cold, warm, "image", "warm")
	check(warm, cold, "", "cold")
}

func TestP2CSelectTieBreakingNoThunderingHerd(t *testing.T) {
	const trials = 16000
	cached := map[string]struct{}{"warm": {}}
	var nodes []P2CCandidate
	for _, id := range []string{"f", "d", "b", "h", "a", "g", "e", "c"} {
		nodes = append(nodes, P2CCandidate{NodeID: id, LoadBps: 400, CachedTemplates: cached})
	}
	for _, templateID := range []string{"cold", "warm"} {
		rng := rand.New(rand.NewPCG(1, 2))
		counts := make(map[string]int)
		var first int
		draw := func(n int) int {
			i := rng.IntN(n)
			if n == len(nodes) {
				first = i
			}
			return i
		}
		for range trials {
			got, ok := SelectP2C(nodes, templateID, draw)
			if !ok || got.NodeID != nodes[first].NodeID {
				t.Fatalf("%s tie: chose %q instead of first draw %q", templateID, got.NodeID, nodes[first].NodeID)
			}
			counts[got.NodeID]++
		}
		want := trials / len(nodes)
		for _, node := range nodes {
			if n := counts[node.NodeID]; n < want-want/10 || n > want+want/10 {
				t.Fatalf("%s ties skewed toward particular nodes: %v", templateID, counts)
			}
		}
	}
}

func TestP2CSelectLoadBalancing(t *testing.T) {
	var nodes []P2CCandidate
	for _, id := range []string{"a", "b", "c", "d"} {
		nodes = append(nodes, P2CCandidate{NodeID: "heavy-" + id, LoadBps: 9000},
			P2CCandidate{NodeID: id, Draining: true}, P2CCandidate{NodeID: "light-" + id, LoadBps: 500})
	}
	rng := rand.New(rand.NewPCG(3, 4))
	light, heavy := 0, 0
	for range 8000 {
		got, ok := SelectP2C(nodes, "", rng.IntN)
		if !ok || got.Draining {
			t.Fatalf("invalid selection: %+v", got)
		}
		if got.LoadBps == 500 {
			light++
		} else {
			heavy++
		}
	}
	// A heavy node wins only on a heavy-heavy draw: (4/8)*(3/7) = 3/14.
	if heavy == 0 || light < 3*heavy {
		t.Fatalf("light=%d heavy=%d, want a strong preference for light nodes", light, heavy)
	}
}
