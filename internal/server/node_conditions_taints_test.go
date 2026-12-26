package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNodeConditionsScheduling(t *testing.T) {
	for _, tc := range []struct {
		kind        NodeConditionType
		whenTrue    string
		whenUnknown string
	}{
		{NodeConditionMemoryPressure, "MemoryPressure=True: Probe_2", ""},
		{NodeConditionDiskPressure, "DiskPressure=True: Probe_2", ""},
		{NodeConditionKVMUnavailable, "KVMUnavailable=True: Probe_2", "KVMUnavailable=Unknown: Probe_2"},
		{NodeConditionHelperDegraded, "HelperDegraded=True: Probe_2", ""},
		{NodeConditionStorageUnreachable, "StorageUnreachable=True: Probe_2", "StorageUnreachable=Unknown: Probe_2"},
	} {
		for _, state := range []struct {
			status ConditionStatus
			want   string
		}{
			{ConditionTrue, tc.whenTrue},
			{ConditionFalse, ""},
			{ConditionUnknown, tc.whenUnknown},
		} {
			t.Run(string(tc.kind)+"/"+string(state.status), func(t *testing.T) {
				conditions := []NodeCondition{{Type: tc.kind, Status: state.status, Reason: "Probe_2", Message: "private details"}}
				allowed, reason := NodeConditionsAllowScheduling(conditions)
				if allowed != (state.want == "") || reason != state.want {
					t.Fatalf("got (%t, %q), want (%t, %q)", allowed, reason, state.want == "", state.want)
				}
			})
		}
	}
}

func TestNodeConditionsPrecedence(t *testing.T) {
	kvm := NodeCondition{Type: NodeConditionKVMUnavailable, Status: ConditionUnknown}
	storage := NodeCondition{Type: NodeConditionStorageUnreachable, Status: ConditionUnknown}
	memory := NodeCondition{Type: NodeConditionMemoryPressure, Status: ConditionTrue}
	disk := NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionTrue}
	helper := NodeCondition{Type: NodeConditionHelperDegraded, Status: ConditionTrue}
	for _, tc := range []struct {
		conditions []NodeCondition
		want       string
	}{
		{nil, ""},
		{[]NodeCondition{}, ""},
		{[]NodeCondition{{Type: NodeConditionDiskPressure, Status: ConditionTrue, Reason: "A"}}, "DiskPressure=True: A"},
		{[]NodeCondition{helper, memory, storage, disk, kvm}, "KVMUnavailable=Unknown"},
		{[]NodeCondition{memory, helper, disk, storage}, "StorageUnreachable=Unknown"},
		{[]NodeCondition{disk, memory, helper}, "MemoryPressure=True"},
		{[]NodeCondition{helper, disk}, "DiskPressure=True"},
		{[]NodeCondition{{Type: NodeConditionKVMUnavailable, Status: ConditionFalse}, helper}, "HelperDegraded=True"},
	} {
		for range 2 {
			before := slices.Clone(tc.conditions)
			allowed, reason := NodeConditionsAllowScheduling(tc.conditions)
			if allowed != (tc.want == "") || reason != tc.want {
				t.Errorf("conditions %v: got (%t, %q), want (%t, %q)", before, allowed, reason, tc.want == "", tc.want)
			}
			if !slices.Equal(tc.conditions, before) {
				t.Fatal("admission changed the input conditions")
			}
			slices.Reverse(tc.conditions)
		}
	}
}

func TestNodeConditionsValidation(t *testing.T) {
	blocker := NodeCondition{
		Type:    NodeConditionKVMUnavailable,
		Status:  ConditionTrue,
		Reason:  strings.Repeat("A", 128),
		Message: strings.Repeat("é", 512),
	}
	if err := ValidateNodeConditions([]NodeCondition{blocker}); err != nil {
		t.Fatalf("valid reason and message at byte limits: %v", err)
	}
	tooMany := slices.Repeat([]NodeCondition{blocker}, len(nodeConditionOrder)+1)
	if allowed, reason := NodeConditionsAllowScheduling(tooMany); allowed || reason != "invalid node conditions" {
		t.Errorf("oversized report returned (%t, %q)", allowed, reason)
	}
	for _, tc := range []struct {
		name string
		bad  NodeCondition
	}{
		{"unknown type", NodeCondition{Type: "Attacker", Status: ConditionFalse}},
		{"unknown status", NodeCondition{Type: NodeConditionDiskPressure, Status: "Attacker"}},
		{"duplicate", NodeCondition{Type: NodeConditionKVMUnavailable, Status: ConditionFalse, Reason: "Attacker"}},
		{"reason starts with digit", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionTrue, Reason: "1Attacker"}},
		{"reason punctuation", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionTrue, Reason: "Attacker!"}},
		{"reason too long", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionTrue, Reason: blocker.Reason + "a"}},
		{"message too long", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionTrue, Message: blocker.Message + "a"}},
		{"invalid UTF-8", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionFalse, Message: "Attacker\xff"}},
		{"newline", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionFalse, Message: "Attacker\n"}},
		{"Unicode control", NodeCondition{Type: NodeConditionDiskPressure, Status: ConditionFalse, Message: "Attacker\u0085"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conditions := []NodeCondition{blocker, tc.bad}
			if err := ValidateNodeConditions(conditions); err == nil || strings.Contains(err.Error(), "Attacker") {
				t.Errorf("expected a sanitized validation error, got %v", err)
			}
			if allowed, reason := NodeConditionsAllowScheduling(conditions); allowed || reason != "invalid node conditions" {
				t.Errorf("invalid report returned (%t, %q)", allowed, reason)
			}
		})
	}
}

func TestNodeTaintsAdmission(t *testing.T) {
	pool := NodeTaint{Key: "pool", Value: "browser", Effect: TaintEffectNoSchedule}
	gpu := NodeTaint{Key: "example.org/gpu", Effect: TaintEffectNoSchedule}
	softPool := NodeTaint{Key: "pool", Value: "browser", Effect: TaintEffectPreferNoSchedule}
	spot := NodeTaint{Key: "spot", Effect: TaintEffectPreferNoSchedule}
	equal := Toleration{Key: "pool", Operator: TolerationOpEqual, Value: "browser"}
	exists := Toleration{Key: "pool", Operator: TolerationOpExists}
	wildcard := Toleration{Operator: TolerationOpExists}
	softOnly := Toleration{Key: "pool", Operator: TolerationOpExists, Effect: TaintEffectPreferNoSchedule}
	for _, tc := range []struct {
		name        string
		taints      []NodeTaint
		tolerations []Toleration
		allowed     bool
		penalty     int
	}{
		{"no taints", nil, nil, true, 0},
		{"default request", []NodeTaint{pool}, nil, false, 0},
		{"equal", []NodeTaint{pool}, []Toleration{equal}, true, 0},
		{"default equal", []NodeTaint{pool}, []Toleration{{Key: "pool", Value: "browser"}}, true, 0},
		{"exists", []NodeTaint{pool}, []Toleration{exists}, true, 0},
		{"wildcard", []NodeTaint{pool, gpu}, []Toleration{wildcard}, true, 0},
		{"wrong value", []NodeTaint{pool}, []Toleration{{Key: "pool", Value: "other"}}, false, 0},
		{"wrong effect", []NodeTaint{pool}, []Toleration{softOnly}, false, 0},
		{"one hard match missing", []NodeTaint{pool, gpu}, []Toleration{exists}, false, 0},
		{"separate hard matches", []NodeTaint{pool, gpu}, []Toleration{{Key: "example.org/gpu"}, equal}, true, 0},
		{"only soft", []NodeTaint{spot, softPool}, nil, true, 2},
		{"partial soft match", []NodeTaint{softPool, spot}, []Toleration{softOnly}, true, 1},
		{"same key both effects", []NodeTaint{pool, softPool}, []Toleration{equal}, true, 0},
		{"soft match only", []NodeTaint{pool, softPool}, []Toleration{softOnly}, false, 0},
		{"hard wildcard only", []NodeTaint{pool, spot}, []Toleration{{Operator: TolerationOpExists, Effect: TaintEffectNoSchedule}}, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ToleratesAllNoSchedule(tc.taints, tc.tolerations); got != tc.allowed {
				t.Errorf("allowed = %t, want %t", got, tc.allowed)
			}
			if got := UntoleratedPreferNoSchedule(tc.taints, tc.tolerations); got != tc.penalty {
				t.Errorf("penalty = %d, want %d", got, tc.penalty)
			}
		})
	}
}

func TestNodeTaintsTolerates(t *testing.T) {
	pool := NodeTaint{Key: "pool", Value: "browser", Effect: TaintEffectNoSchedule}
	for _, tc := range []struct {
		toleration Toleration
		want       bool
	}{
		{Toleration{Key: "pool", Value: "browser", Operator: "Unknown"}, false},
		{Toleration{Operator: TolerationOpEqual, Value: "browser"}, false},
		{Toleration{Key: "pool", Operator: TolerationOpEqual, Value: "other"}, false},
		{Toleration{Key: "other", Operator: TolerationOpExists}, false},
		{Toleration{Key: "pool", Operator: TolerationOpExists, Effect: TaintEffectNoSchedule}, true},
	} {
		if got := tc.toleration.Tolerates(pool); got != tc.want {
			t.Errorf("%+v: got %t, want %t", tc.toleration, got, tc.want)
		}
	}
}

func TestNodeTaintsValidation(t *testing.T) {
	var taints []NodeTaint
	var tolerations []Toleration
	for i := range 33 {
		key := fmt.Sprintf("pool-%d", i)
		taints = append(taints, NodeTaint{Key: key, Effect: TaintEffectPreferNoSchedule})
		tolerations = append(tolerations, Toleration{Key: key})
	}
	if got := UntoleratedPreferNoSchedule(taints[:32], nil); got != 32 {
		t.Fatalf("maximum valid penalty = %d, want 32", got)
	}
	if got := UntoleratedPreferNoSchedule(taints[:32], tolerations[:32]); got != 0 {
		t.Fatalf("penalty with 32 matches = %d, want 0", got)
	}
	for _, tc := range []struct {
		name        string
		taints      []NodeTaint
		tolerations []Toleration
	}{
		{"missing effect", []NodeTaint{{Key: "pool"}}, nil},
		{"unknown effect", []NodeTaint{{Key: "pool", Effect: "NoExecute"}}, nil},
		{"duplicate key and effect", []NodeTaint{taints[0], {Key: taints[0].Key, Value: "other", Effect: TaintEffectPreferNoSchedule}}, nil},
		{"missing taint key", []NodeTaint{{Effect: TaintEffectNoSchedule}}, nil},
		{"bad taint key", []NodeTaint{{Key: "Bad", Effect: TaintEffectNoSchedule}}, nil},
		{"bad taint value", []NodeTaint{{Key: "pool", Value: "a/b", Effect: TaintEffectNoSchedule}}, nil},
		{"too many taints", taints, nil},
		{"exists with value", nil, []Toleration{{Key: "pool", Operator: TolerationOpExists, Value: "browser"}}},
		{"empty equal key", nil, []Toleration{{Operator: TolerationOpEqual}}},
		{"empty default key", nil, []Toleration{{}}},
		{"bad toleration key", nil, []Toleration{{Key: "pool/extra/key", Operator: TolerationOpExists}}},
		{"bad toleration value", nil, []Toleration{{Key: "pool", Value: "a/b"}}},
		{"unknown operator", nil, []Toleration{{Key: "pool", Operator: "Unknown"}}},
		{"unknown toleration effect", nil, []Toleration{{Key: "pool", Effect: "NoExecute"}}},
		{"too many tolerations", nil, tolerations},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ValidateNodeTaints(tc.taints) == nil && ValidateTolerations(tc.tolerations) == nil {
				t.Error("accepted invalid input")
			}
			if ToleratesAllNoSchedule(tc.taints, tc.tolerations) {
				t.Error("invalid input allowed admission")
			}
			if got := UntoleratedPreferNoSchedule(tc.taints, tc.tolerations); got != MaxNodeTaints+1 {
				t.Errorf("invalid input penalty = %d, want %d", got, MaxNodeTaints+1)
			}
		})
	}
}
