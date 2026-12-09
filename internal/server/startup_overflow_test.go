package server

import (
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCapacityQueueAcceptingWithoutCPUHeadroom(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode = "queue"
		q := 2
		v.StartupOverflowMaxQueued = &q
		*v.AvailableCPUMilli = 0
	})
	r := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	queued, fit := d.rankCapacity(nodes[0], &r, time.Now())
	if !fit {
		t.Fatal("queue accepting node excluded")
	}
	immediate, fit := d.rankCapacity(nodes[1], &r, time.Now())
	if !fit || !betterCapacity(immediate, queued) {
		t.Fatal("immediate CPU headroom not preferred")
	}
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode = "queue"
		q := 2
		v.StartupOverflowMaxQueued = &q
		*v.AvailableCPUMilli = 0
		*v.Waiting = 2
	})
	if _, fit = d.rankCapacity(nodes[0], &r, time.Now()); fit {
		t.Fatal("full queue selected")
	}
}

func TestCreationResourceRefusalReturns503NotOutcomeUnknown(t *testing.T) {
	recorder := httptest.NewRecorder()
	gateway := &sandboxGateway{}
	gateway.creationError(recorder, &nodeagent.Error{Code: "execution_failed", Cleaned: true, StartupStage: "node resources"})
	if recorder.Code != 503 || strings.Contains(recorder.Body.String(), "outcome unknown") {
		t.Fatalf("clean refusal: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestPrivateCeilingAdmissionReasonDoesNotLeakIntoPublicCreationFailure(t *testing.T) {
	recorder := httptest.NewRecorder()
	gateway := &sandboxGateway{}
	gateway.creationError(recorder, &nodeagent.Error{Code: "egress_ceiling_changed_requires_drain", Cleaned: true})
	if recorder.Code != 503 || strings.Contains(recorder.Body.String(), "egress_ceiling") || strings.Contains(recorder.Body.String(), "custody") {
		t.Fatalf("private admission cause leaked publicly: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestCapacityImmediateCPUFitBeatsLowerQueuePressure(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	d.defaultProfile.CPUCount = 2
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode = "queue"
		q := 2
		v.StartupOverflowMaxQueued = &q
		*v.AvailableCPUMilli = 1000 // 87.5% CPU pressure; request needs 2000m.
	})
	capacityObserve(t, d, nodes[1], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		*v.MemoryPoolBytes = 10 << 30
		*v.CommittedMemoryBytes = 9 << 30
		*v.AvailableMemoryBytes = 1 << 30 // 90% RAM pressure, but immediately usable.
	})
	request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	queued, queueFit := d.rankCapacity(nodes[0], &request, time.Now())
	immediate, immediateFit := d.rankCapacity(nodes[1], &request, time.Now())
	if !queueFit || !immediateFit || queued.pressure != 8750 || immediate.pressure != 9000 || !betterCapacity(immediate, queued) {
		t.Fatalf("CPU immediacy lost to aggregate pressure: queue=%+v immediate=%+v", queued, immediate)
	}
}

// A preferred-tier queue node (low pressure, no waiters) must still lose to an
// immediately startable node in the non-preferred tier.
func TestCapacityImmediateCPUFitBeatsPreferredQueueNode(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	d.defaultProfile.CPUCount = 2
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode = "queue"
		q := 2
		v.StartupOverflowMaxQueued = &q
		*v.CapacityCPUMilli = 8000
		*v.AvailableCPUMilli = 1900 // 76.25% pressure; request needs 2000m.
	})
	capacityObserve(t, d, nodes[1], func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		*v.MemoryPoolBytes = 10 << 30
		*v.CommittedMemoryBytes = 9 << 30
		*v.AvailableMemoryBytes = 1 << 30 // 90% RAM pressure, but immediately usable.
	})
	request := capacityRequest{profile: d.defaultProfile, storage: placementStorage{Mode: "none"}}
	queued, queueFit := d.rankCapacity(nodes[0], &request, time.Now())
	immediate, immediateFit := d.rankCapacity(nodes[1], &request, time.Now())
	if !queueFit || !immediateFit || !queued.preferred || immediate.preferred || !betterCapacity(immediate, queued) || betterCapacity(queued, immediate) {
		t.Fatalf("preferred queue node beat immediate fit: queue=%+v immediate=%+v", queued, immediate)
	}
}
