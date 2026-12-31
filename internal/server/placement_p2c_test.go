package server

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

func TestP2CPlacementTrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, nodes := capacityTestRouter(t, 2)
		nodes[1].outstanding = 1 // Its only gate slot is already projected to be used.
		req := capacityRequest{p2c: true, profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
		d.sampleCapacity(&req)
		now := time.Now()
		if allocs := testing.AllocsPerRun(100, func() {
			best, sample := d.chooseCapacityP2C(&req, now, false)
			if best.node != nodes[0] || sample != nil {
				t.Fatal("unexpected untraced decision")
			}
		}); allocs != 0 {
			t.Fatalf("disabled placement diagnostics allocated %g times", allocs)
		}

		var logs strings.Builder
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{
			ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if !d.mu.TryLock() {
					t.Fatal("placement log formatted while holding router.mu")
				}
				d.mu.Unlock()
				return a
			},
		})))
		choose := func(ctx context.Context) {
			r := req
			got, complete, err := d.capacityCandidate(ctx, &r)
			if err != nil || got != nodes[0] {
				t.Fatalf("unexpected selection: %v, %v", got, err)
			}
			complete()
		}
		choose(t.Context())
		if logs.Len() != 0 {
			t.Fatal("placement logged without phase tracing")
		}
		ctx := phasetrace.WithRecorder(t.Context(), phasetrace.NewRecorder("create", 16))
		choose(ctx)
		choose(ctx)
		for _, field := range []string{"winningBranch=projectedSlotFit", "winner.node=node-00", "winner.slots=8",
			"winner.availableCPU=7000", "winner.active=0", "winner.waiting=0", "winner.syncOutstanding=0", "winner.asyncOutstanding=0",
			"winner.projectedPressure=1250", "winner.startupBps=1250", "winner.burstPenalty=0", "winner.gateSlotBps=9000",
			"runnerUp.node=node-01", "runnerUp.syncOutstanding=1", "runnerUp.startupBps=2500"} {
			if strings.Count(logs.String(), field) != 1 {
				t.Fatalf("want one %s in pre-selection comparison: %s", field, logs.String())
			}
		}
		time.Sleep(time.Second)
		choose(ctx)
		if strings.Count(logs.String(), "winningBranch=") != 2 {
			t.Fatalf("sampling interval did not reopen: %s", logs.String())
		}
	})
}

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
