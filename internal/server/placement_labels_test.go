package server

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestLabelPlacementKeysAndValues(t *testing.T) {
	prefix := strings.Repeat("a", 253)
	name := strings.Repeat("b", 63)
	for _, key := range []string{"a", "0", "rack-2.1_a", "example.org/gpu-type", "a_b/c_d", name, prefix + "/" + name} {
		if err := ValidateLabelKey(key); err != nil {
			t.Errorf("key %q: %v", key, err)
		}
	}
	for _, key := range []string{
		"", "A", "a/B", "A/b", " a", "a ", "a b", "a\nb", "a:b", "café", "-a", "a-", "_a", "a_", ".a", "a.",
		"/a", "a/", "a//b", "a/b/c", "a..b", "a..b/c", "a/b..c", "a-/b", "a./b", "a_/b", "a/-b", "a/.b", "a/_b",
		name + "x", prefix + "x/b", "a/" + name + "x", prefix + "/" + name + "x",
	} {
		if ValidateLabelKey(key) == nil {
			t.Errorf("accepted key %q", key)
		}
	}
	for _, value := range []string{"", "0", "A", "North_2.A-1", "a..b", name} {
		if err := ValidateLabelValue(value); err != nil {
			t.Errorf("value %q: %v", value, err)
		}
	}
	for _, value := range []string{"a/b", "@", "a b", " ", "a\n", "é", "-a", "a-", "_a", "a_", ".a", "a.", name + "x"} {
		if ValidateLabelValue(value) == nil {
			t.Errorf("accepted value %q", value)
		}
	}
}

func TestLabelPlacementValidation(t *testing.T) {
	labels := make(map[string]string)
	for i := range 32 {
		labels[fmt.Sprintf("label-%d", i)] = ""
	}
	if err := ValidateNodeLabels(labels); err != nil {
		t.Fatal(err)
	}
	labels["extra"] = "value"
	for _, invalid := range []map[string]string{labels, {"bad/key/extra": "v"}, {"key": "bad!"}} {
		if ValidateNodeLabels(invalid) == nil {
			t.Errorf("accepted invalid node labels: %v", invalid)
		}
	}

	exists := core.LabelRequirement{Key: "disk", Operator: LabelOpExists}
	in := core.LabelRequirement{Key: "arch", Operator: LabelOpIn, Values: make([]string, 32)}
	constraints := slices.Repeat([]core.LabelRequirement{exists}, 15)
	pairs := map[string]string{"rack": "A"}
	term := PreferredLabelTerm{Weight: 100, MatchLabels: pairs, MatchExpressions: constraints}
	for _, valid := range []LabelSelector{
		{},
		{MatchLabels: pairs, MatchExpressions: constraints, PreferredLabels: slices.Repeat([]PreferredLabelTerm{term}, 16)},
		{MatchExpressions: []core.LabelRequirement{in, {Key: "test", Operator: LabelOpNotIn, Values: []string{""}}, {Key: "gpu", Operator: LabelOpDoesNotExist}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 1, MatchExpressions: []core.LabelRequirement{exists}}}},
	} {
		if err := ValidateLabelSelector(valid); err != nil {
			t.Errorf("valid selector: %v", err)
		}
	}
	for _, req := range []core.LabelRequirement{
		{Key: "disk", Operator: "Equals", Values: []string{"ssd"}},
		{Key: "Disk", Operator: LabelOpExists},
		{Key: "disk", Operator: LabelOpExists, Values: []string{""}},
		{Key: "disk", Operator: LabelOpDoesNotExist, Values: []string{"ssd"}},
		{Key: "arch", Operator: LabelOpIn},
		{Key: "arch", Operator: LabelOpNotIn, Values: []string{}},
		{Key: "arch", Operator: LabelOpIn, Values: []string{"arm", "x/y"}},
		{Key: "arch", Operator: LabelOpNotIn, Values: []string{"-bad"}},
		{Key: "arch", Operator: LabelOpIn, Values: make([]string, 33)},
		{Key: "arch", Operator: LabelOpNotIn, Values: make([]string, 33)},
	} {
		if ValidateLabelSelector(LabelSelector{MatchExpressions: []core.LabelRequirement{req}}) == nil {
			t.Errorf("accepted invalid expression: %+v", req)
		}
	}
	for _, invalid := range []LabelSelector{
		{MatchLabels: map[string]string{"BAD": ""}},
		{MatchLabels: map[string]string{"good": "!"}},
		{MatchLabels: pairs, MatchExpressions: append(constraints, exists)},
		{PreferredLabels: slices.Repeat([]PreferredLabelTerm{term}, 17)},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 1}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 0, MatchLabels: pairs}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 101, MatchLabels: pairs}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 10, MatchLabels: pairs, MatchExpressions: append(constraints, in)}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 10, MatchLabels: map[string]string{"x": "!"}}}},
		{PreferredLabels: []PreferredLabelTerm{{Weight: 10, MatchExpressions: []core.LabelRequirement{{Key: "k", Operator: LabelOpIn}}}}},
	} {
		if ValidateLabelSelector(invalid) == nil {
			t.Errorf("accepted invalid selector: %+v", invalid)
		}
	}
}

func TestLabelPlacementHardMatching(t *testing.T) {
	s := LabelSelector{
		MatchLabels: map[string]string{"zone": "east", "dedicated": ""},
		MatchExpressions: []core.LabelRequirement{
			{Key: "arch", Operator: LabelOpIn, Values: []string{"amd64", "arm64"}},
			{Key: "pool", Operator: LabelOpNotIn, Values: []string{"", "spot"}},
			{Key: "gpu", Operator: LabelOpExists},
			{Key: "draining", Operator: LabelOpDoesNotExist},
		},
	}
	labels := map[string]string{"zone": "east", "dedicated": "", "arch": "arm64", "gpu": "", "pool": "steady"}
	if s.IsEmpty() || !s.Matches(labels) || s.Matches(nil) {
		t.Fatal("unexpected result for combined hard constraints")
	}
	for key, value := range map[string]string{"zone": "west", "dedicated": "no", "arch": "x86", "pool": "spot", "draining": ""} {
		wrong := maps.Clone(labels)
		wrong[key] = value
		if s.Matches(wrong) {
			t.Errorf("matched %s=%q", key, value)
		}
	}
	for _, key := range []string{"zone", "dedicated", "arch", "gpu", "pool"} {
		missing := maps.Clone(labels)
		delete(missing, key)
		if s.Matches(missing) != (key == "pool") {
			t.Errorf("incorrect absent-key handling for %s", key)
		}
	}
	emptyValue := LabelSelector{MatchExpressions: []core.LabelRequirement{{Key: "k", Operator: LabelOpIn, Values: []string{""}}}}
	if emptyValue.Matches(nil) || !emptyValue.Matches(map[string]string{"k": ""}) {
		t.Fatal("In must distinguish absent keys from present empty values")
	}
}

func TestLabelPlacementRanking(t *testing.T) {
	s := LabelSelector{PreferredLabels: []PreferredLabelTerm{
		{Weight: 40, MatchLabels: map[string]string{"zone": "east"}},
		{Weight: 25, MatchLabels: map[string]string{"disk": "ssd"}, MatchExpressions: []core.LabelRequirement{{Key: "gpu", Operator: LabelOpExists}}},
	}}
	if s.IsEmpty() || !s.Matches(nil) || s.PreferenceScore(nil) != 0 {
		t.Fatal("preferences alone must not exclude candidates")
	}
	s.MatchLabels = map[string]string{"env": "prod"}
	nodes := []LabeledNodeCandidate{
		{NodeID: "stacked", Labels: map[string]string{"env": "prod", "zone": "east", "disk": "ssd", "gpu": ""}, BaseScore: -1},
		{NodeID: "b", Labels: map[string]string{"env": "prod", "zone": "east", "disk": "ssd"}, BaseScore: 1},
		{NodeID: "a", Labels: map[string]string{"env": "prod", "zone": "east", "gpu": "yes"}, BaseScore: 1},
		{NodeID: "z", Labels: map[string]string{"env": "prod", "zone": "east"}, BaseScore: 2},
		{NodeID: "base", Labels: map[string]string{"env": "prod"}, BaseScore: 1000},
		{NodeID: "excluded", Labels: map[string]string{"zone": "east", "disk": "ssd", "gpu": "yes"}, BaseScore: 1001},
	}
	wantIDs := []string{"stacked", "z", "a", "b", "base"}
	wantWeights := []int{65, 40, 40, 40, 0}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 40 {
		rng.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
		before := slices.Clone(nodes)
		for i := range before {
			before[i].Labels = maps.Clone(nodes[i].Labels)
		}
		ranked, err := FilterAndRankNodesByLabels(nodes, s)
		if err != nil || len(ranked) != len(wantIDs) {
			t.Fatalf("ranked = %+v, err = %v", ranked, err)
		}
		for i, got := range ranked {
			if got.Candidate.NodeID != wantIDs[i] || got.PreferenceWeight != wantWeights[i] {
				t.Fatalf("rank %d: %+v, want %s with weight %d", i, got, wantIDs[i], wantWeights[i])
			}
		}
		if !reflect.DeepEqual(nodes, before) {
			t.Fatal("ranking modified the input")
		}
	}
}

func TestLabelPlacementEmptySelectorAndRefusal(t *testing.T) {
	var empty LabelSelector
	if !empty.IsEmpty() || !empty.Matches(nil) || empty.PreferenceScore(nil) != 0 {
		t.Fatal("empty selector should match without a preference")
	}
	nodes := []LabeledNodeCandidate{
		{NodeID: "same", Node: &executionNode{}}, {NodeID: "same", Node: &executionNode{}}, {NodeID: "last", BaseScore: -1},
	}
	ranked, err := FilterAndRankNodesByLabels(nodes, empty)
	if err != nil || len(ranked) != 3 || ranked[0].Candidate.Node != nodes[0].Node || ranked[1].Candidate.Node != nodes[1].Node || ranked[2].Candidate.NodeID != "last" {
		t.Fatalf("empty selector lost a candidate or reordered tied nodes: %+v, %v", ranked, err)
	}
	for _, candidates := range [][]LabeledNodeCandidate{nil, nodes} {
		s := LabelSelector{MatchLabels: map[string]string{"zone": "west"}}
		if len(candidates) == 0 {
			s = empty
		}
		got, err := FilterAndRankNodesByLabels(candidates, s)
		var refusal *PlacementLabelRefusalError
		if got != nil || !errors.Is(err, ErrNoMatchingLabelNode) || !errors.As(err, &refusal) ||
			refusal.Reason != "no_matching_label_node" || refusal.CandidateCount != len(candidates) || !reflect.DeepEqual(refusal.Selector, s) {
			t.Fatalf("unexpected refusal: %+v, %v", got, err)
		}
	}
	if _, err := FilterAndRankNodesByLabels(nil, LabelSelector{MatchLabels: map[string]string{"BAD": ""}}); err == nil || errors.Is(err, ErrNoMatchingLabelNode) {
		t.Fatalf("validation must precede placement refusal: %v", err)
	}
}
