package server

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	MaxNodeLabels             = 32
	MaxSelectorConstraints    = core.MaxPlacementConstraints
	MaxPreferredLabelTerms    = 16
	MaxLabelRequirementValues = 32
	MaxLabelValueLength       = 63
	MinPreferredLabelWeight   = 1
	MaxPreferredLabelWeight   = 100

	maxLabelPrefixLength = 253
	maxLabelNameLength   = 63
)

var (
	labelKeyPart = regexp.MustCompile(`^[a-z0-9]([-a-z0-9_.]*[a-z0-9])?$`)
	labelValue   = regexp.MustCompile(`^[a-zA-Z0-9]([-a-zA-Z0-9_.]*[a-zA-Z0-9])?$`)
)

// ValidateLabelKey accepts a name with an optional, slash-separated prefix.
func ValidateLabelKey(key string) error {
	if len(key) > maxLabelPrefixLength+1+maxLabelNameLength || strings.Contains(key, "..") {
		return errors.New("invalid label key")
	}
	name := key
	if prefix, suffix, ok := strings.Cut(key, "/"); ok {
		if len(prefix) > maxLabelPrefixLength || !labelKeyPart.MatchString(prefix) {
			return errors.New("invalid label key prefix")
		}
		name = suffix
	}
	if len(name) > maxLabelNameLength || !labelKeyPart.MatchString(name) {
		return errors.New("invalid label key name")
	}
	return nil
}

func ValidateLabelValue(value string) error {
	if len(value) > MaxLabelValueLength || (value != "" && !labelValue.MatchString(value)) {
		return errors.New("invalid label value")
	}
	return nil
}

func ValidateNodeLabels(labels map[string]string) error {
	if len(labels) > MaxNodeLabels {
		return fmt.Errorf("node may have at most %d labels", MaxNodeLabels)
	}
	for key := range labels {
		if strings.HasPrefix(key, hardwareLabelPrefix) {
			return fmt.Errorf("%s: hardware labels are read-only", key)
		}
	}
	return validateLabelPairs(labels)
}

func validateLabelPairs(labels map[string]string) error {
	for key, value := range labels {
		if err := ValidateLabelKey(key); err != nil {
			return err
		}
		if err := ValidateLabelValue(value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

const (
	LabelOpIn           = "In"
	LabelOpNotIn        = "NotIn"
	LabelOpExists       = "Exists"
	LabelOpDoesNotExist = "DoesNotExist"
)

type PreferredLabelTerm struct {
	Weight           int                     `json:"weight"`
	MatchLabels      map[string]string       `json:"matchLabels,omitempty"`
	MatchExpressions []core.LabelRequirement `json:"matchExpressions,omitempty"`
}

// LabelSelector requires all hard matchers. Preferred terms only affect ranking.
type LabelSelector struct {
	MatchLabels      map[string]string       `json:"matchLabels,omitempty"`
	MatchExpressions []core.LabelRequirement `json:"matchExpressions,omitempty"`
	PreferredLabels  []PreferredLabelTerm    `json:"preferredLabels,omitempty"`
}

func ValidateLabelSelector(selector LabelSelector) error {
	if len(selector.PreferredLabels) > MaxPreferredLabelTerms {
		return fmt.Errorf("at most %d preferred label terms allowed", MaxPreferredLabelTerms)
	}
	if err := validateLabelMatchers(selector.MatchLabels, selector.MatchExpressions); err != nil {
		return err
	}
	for i, term := range selector.PreferredLabels {
		if term.Weight < MinPreferredLabelWeight || term.Weight > MaxPreferredLabelWeight {
			return fmt.Errorf("preferredLabels[%d]: weight must be in %d..%d", i, MinPreferredLabelWeight, MaxPreferredLabelWeight)
		}
		if len(term.MatchLabels)+len(term.MatchExpressions) == 0 {
			return fmt.Errorf("preferredLabels[%d]: at least one matcher is required", i)
		}
		if err := validateLabelMatchers(term.MatchLabels, term.MatchExpressions); err != nil {
			return fmt.Errorf("preferredLabels[%d]: %w", i, err)
		}
	}
	return nil
}

func validateLabelMatchers(pairs map[string]string, expressions []core.LabelRequirement) error {
	if len(pairs)+len(expressions) > MaxSelectorConstraints {
		return fmt.Errorf("at most %d label constraints allowed", MaxSelectorConstraints)
	}
	if err := validateLabelPairs(pairs); err != nil {
		return fmt.Errorf("matchLabels: %w", err)
	}
	for i, req := range expressions {
		if err := ValidateLabelKey(req.Key); err != nil {
			return fmt.Errorf("matchExpressions[%d]: %w", i, err)
		}
		switch req.Operator {
		case LabelOpIn, LabelOpNotIn:
			if len(req.Values) == 0 || len(req.Values) > MaxLabelRequirementValues {
				return fmt.Errorf("matchExpressions[%d]: %s requires 1..%d values", i, req.Operator, MaxLabelRequirementValues)
			}
			for _, value := range req.Values {
				if err := ValidateLabelValue(value); err != nil {
					return fmt.Errorf("matchExpressions[%d]: %w", i, err)
				}
			}
		case LabelOpExists, LabelOpDoesNotExist:
			if len(req.Values) != 0 {
				return fmt.Errorf("matchExpressions[%d]: %s takes no values", i, req.Operator)
			}
		default:
			return fmt.Errorf("matchExpressions[%d]: unknown label operator", i)
		}
	}
	return nil
}

func (s *LabelSelector) requiredPlacement() core.Placement {
	if s == nil {
		return core.Placement{}
	}
	return core.Placement{Labels: s.MatchLabels, Expressions: s.MatchExpressions}
}

func (s LabelSelector) IsEmpty() bool {
	return len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0 && len(s.PreferredLabels) == 0
}

// Matches evaluates only the hard constraints. NotIn also matches an absent key.
func (s LabelSelector) Matches(labels map[string]string) bool {
	for key, want := range s.MatchLabels {
		if value, ok := labels[key]; !ok || value != want {
			return false
		}
	}
	for _, req := range s.MatchExpressions {
		value, present := labels[req.Key]
		switch req.Operator {
		case LabelOpIn:
			if !present || !slices.Contains(req.Values, value) {
				return false
			}
		case LabelOpNotIn:
			if present && slices.Contains(req.Values, value) {
				return false
			}
		case LabelOpExists:
			if !present {
				return false
			}
		case LabelOpDoesNotExist:
			if present {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (s LabelSelector) PreferenceScore(labels map[string]string) int {
	score := 0
	for _, term := range s.PreferredLabels {
		match := LabelSelector{MatchLabels: term.MatchLabels, MatchExpressions: term.MatchExpressions}
		if match.Matches(labels) {
			score += term.Weight
		}
	}
	return score
}

type LabeledNodeCandidate struct {
	NodeID    string
	Labels    map[string]string
	BaseScore int
	Node      *executionNode
}

type RankedLabeledNode struct {
	Candidate        LabeledNodeCandidate
	PreferenceWeight int
}

const LabelPlacementRefusalReason = "no_matching_label_node"

var ErrNoMatchingLabelNode = errors.New(LabelPlacementRefusalReason)

type PlacementLabelRefusalError struct {
	Reason         string
	CandidateCount int
	Selector       LabelSelector
}

func (e *PlacementLabelRefusalError) Error() string {
	return fmt.Sprintf("%s (%d candidates)", e.Reason, e.CandidateCount)
}

func (e *PlacementLabelRefusalError) Unwrap() error { return ErrNoMatchingLabelNode }

// FilterAndRankNodesByLabels returns a new ranking, retaining the original node
// pointers and label maps. Equal scores and IDs preserve input order.
func FilterAndRankNodesByLabels(nodes []LabeledNodeCandidate, selector LabelSelector) ([]RankedLabeledNode, error) {
	if err := ValidateLabelSelector(selector); err != nil {
		return nil, err
	}
	ranked := make([]RankedLabeledNode, 0, len(nodes))
	for _, candidate := range nodes {
		if selector.Matches(candidate.Labels) {
			ranked = append(ranked, RankedLabeledNode{Candidate: candidate, PreferenceWeight: selector.PreferenceScore(candidate.Labels)})
		}
	}
	if len(ranked) == 0 {
		return nil, &PlacementLabelRefusalError{Reason: LabelPlacementRefusalReason, CandidateCount: len(nodes), Selector: selector}
	}
	slices.SortStableFunc(ranked, func(a, b RankedLabeledNode) int {
		if a.PreferenceWeight != b.PreferenceWeight {
			return cmp.Compare(b.PreferenceWeight, a.PreferenceWeight)
		}
		if a.Candidate.BaseScore != b.Candidate.BaseScore {
			return cmp.Compare(b.Candidate.BaseScore, a.Candidate.BaseScore)
		}
		return cmp.Compare(a.Candidate.NodeID, b.Candidate.NodeID)
	})
	return ranked, nil
}
