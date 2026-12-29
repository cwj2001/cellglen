package server

import (
	"math"
	"testing"
)

func TestP2CCostTemplateAffinity(t *testing.T) {
	warm := capacityRank{node: &executionNode{}, projectedPressure: 1200, startup: startupLoad{inFlight: 1, slots: 100}}
	cold := capacityRank{node: &executionNode{}, startup: warm.startup}
	warm.node.config.TemplateID, cold.node.config.TemplateID = "image", "image"
	warm.node.heartbeat.ReadyTemplates = []string{"image"}
	check := func(better, worse capacityRank, templateID string) {
		t.Helper()
		if low, high := better.p2cCost(templateID), worse.p2cCost(templateID); low >= high {
			t.Fatalf("template %q: expected cost of %+v (%d) below %+v (%d)", templateID, better, low, worse, high)
		}
	}
	check(warm, cold, "image")
	check(cold, warm, "other")
	check(cold, warm, "")
	busy := warm
	busy.projectedPressure = 100
	check(busy, warm, "image")
	busy.projectedPressure = 9000
	check(cold, busy, "image")
	busy = warm
	busy.startup.inFlight = 20
	check(cold, busy, "image")
	busy = warm
	busy.burstPenalty = 500
	check(cold, busy, "image")
	busy.burstPenalty = math.MaxUint64
	check(cold, busy, "image")
}
