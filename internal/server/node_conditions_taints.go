package server

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// NodeConditionType identifies a node health signal used for new admissions.
type NodeConditionType string

const (
	// NodeConditionMemoryPressure reports insufficient available memory.
	NodeConditionMemoryPressure NodeConditionType = "MemoryPressure"
	// NodeConditionDiskPressure reports insufficient available disk space.
	NodeConditionDiskPressure NodeConditionType = "DiskPressure"
	// NodeConditionKVMUnavailable reports loss of KVM access.
	NodeConditionKVMUnavailable NodeConditionType = "KVMUnavailable"
	// NodeConditionHelperDegraded reports impaired node helper health.
	NodeConditionHelperDegraded NodeConditionType = "HelperDegraded"
	// NodeConditionStorageUnreachable reports loss of storage connectivity.
	NodeConditionStorageUnreachable NodeConditionType = "StorageUnreachable"
	// NodeConditionTemplateDegraded reports an isolated static template failure.
	NodeConditionTemplateDegraded NodeConditionType = "TemplateDegraded"
)

// ConditionStatus describes whether a node condition is present.
type ConditionStatus string

const (
	// ConditionTrue means the condition is present.
	ConditionTrue ConditionStatus = "True"
	// ConditionFalse means the condition is absent.
	ConditionFalse ConditionStatus = "False"
	// ConditionUnknown means the condition could not be determined.
	ConditionUnknown ConditionStatus = "Unknown"
)

// NodeCondition records a health signal and its most recent transition.
type NodeCondition struct {
	Type               NodeConditionType `json:"type"`
	Status             ConditionStatus   `json:"status"`
	Reason             string            `json:"reason,omitempty"`
	Message            string            `json:"message,omitempty"`
	LastTransitionTime time.Time         `json:"lastTransitionTime"`
}

var nodeConditionOrder = [...]NodeConditionType{
	NodeConditionKVMUnavailable,
	NodeConditionStorageUnreachable,
	NodeConditionMemoryPressure,
	NodeConditionDiskPressure,
	NodeConditionHelperDegraded,
	NodeConditionTemplateDegraded,
}

var nodeConditionReason = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// ValidateNodeConditions checks the health report for invalid or duplicate conditions.
func ValidateNodeConditions(conditions []NodeCondition) error {
	_, err := indexNodeConditions(conditions)
	return err
}

// Index by precedence so admission can validate the whole report before choosing a blocker.
func indexNodeConditions(conditions []NodeCondition) (ordered [len(nodeConditionOrder)]*NodeCondition, err error) {
	if len(conditions) > len(ordered) {
		return ordered, fmt.Errorf("node may have at most %d conditions", len(ordered))
	}
	for i := range conditions {
		c := &conditions[i]
		rank := slices.Index(nodeConditionOrder[:], c.Type)
		if rank < 0 {
			return ordered, fmt.Errorf("conditions[%d]: unknown type", i)
		}
		if ordered[rank] != nil {
			return ordered, fmt.Errorf("conditions[%d]: duplicate type", i)
		}
		switch c.Status {
		case ConditionTrue, ConditionFalse, ConditionUnknown:
		default:
			return ordered, fmt.Errorf("conditions[%d]: unknown status", i)
		}
		if len(c.Reason) > 128 || (c.Reason != "" && !nodeConditionReason.MatchString(c.Reason)) {
			return ordered, fmt.Errorf("conditions[%d]: invalid reason", i)
		}
		if len(c.Message) > 1024 || !utf8.ValidString(c.Message) || strings.IndexFunc(c.Message, unicode.IsControl) >= 0 {
			return ordered, fmt.Errorf("conditions[%d]: invalid message", i)
		}
		ordered[rank] = c
	}
	return ordered, nil
}

// NodeConditionsAllowScheduling returns the first admission blocker, never its free-form message.
func NodeConditionsAllowScheduling(conditions []NodeCondition) (bool, string) {
	ordered, err := indexNodeConditions(conditions)
	if err != nil {
		return false, "invalid node conditions"
	}
	for _, c := range ordered {
		if c == nil || c.Status == ConditionFalse || c.Type == NodeConditionTemplateDegraded {
			continue
		}
		if c.Status == ConditionUnknown && c.Type != NodeConditionKVMUnavailable && c.Type != NodeConditionStorageUnreachable {
			continue
		}
		reason := string(c.Type) + "=" + string(c.Status)
		if c.Reason != "" {
			reason += ": " + c.Reason
		}
		return false, reason
	}
	return true, ""
}

// TaintEffect determines how an untolerated taint affects new admissions.
type TaintEffect string

const (
	// TaintEffectNoSchedule prevents admission.
	TaintEffectNoSchedule TaintEffect = "NoSchedule"
	// TaintEffectPreferNoSchedule lowers the node's preference without blocking admission.
	TaintEffectPreferNoSchedule TaintEffect = "PreferNoSchedule"
)

func (e TaintEffect) valid() bool {
	return e == TaintEffectNoSchedule || e == TaintEffectPreferNoSchedule
}

// NodeTaint restricts placement on a node without affecting running sandboxes.
type NodeTaint struct {
	Key    string      `json:"key"`
	Value  string      `json:"value,omitempty"`
	Effect TaintEffect `json:"effect"`
}

// TolerationOperator selects how to match a taint's value.
type TolerationOperator string

const (
	// TolerationOpEqual requires the same value and is the default operator.
	TolerationOpEqual TolerationOperator = "Equal"
	// TolerationOpExists matches any value and permits a wildcard key.
	TolerationOpExists TolerationOperator = "Exists"
)

// Toleration allows a request to accept matching taints, across all effects if unspecified.
type Toleration struct {
	Key      string             `json:"key,omitempty"`
	Operator TolerationOperator `json:"operator,omitempty"`
	Value    string             `json:"value,omitempty"`
	Effect   TaintEffect        `json:"effect,omitempty"`
}

const (
	// MaxNodeTaints limits the number of taints on a node.
	MaxNodeTaints = 32
	// MaxTolerations limits the number of tolerations on a request.
	MaxTolerations = 32
)

// ValidateNodeTaints checks taint syntax and uniqueness by key and effect.
func ValidateNodeTaints(taints []NodeTaint) error {
	if len(taints) > MaxNodeTaints {
		return fmt.Errorf("node may have at most %d taints", MaxNodeTaints)
	}
	type taintID struct {
		key    string
		effect TaintEffect
	}
	seen := make(map[taintID]bool, len(taints))
	for i, taint := range taints {
		if err := ValidateLabelKey(taint.Key); err != nil {
			return fmt.Errorf("taints[%d]: %w", i, err)
		}
		if err := ValidateLabelValue(taint.Value); err != nil {
			return fmt.Errorf("taints[%d]: %w", i, err)
		}
		if !taint.Effect.valid() {
			return fmt.Errorf("taints[%d]: missing or unknown effect", i)
		}
		id := taintID{key: taint.Key, effect: taint.Effect}
		if seen[id] {
			return fmt.Errorf("taints[%d]: duplicate key and effect", i)
		}
		seen[id] = true
	}
	return nil
}

// ValidateTolerations checks matching rules, including the Exists-only wildcard key.
func ValidateTolerations(tolerations []Toleration) error {
	if len(tolerations) > MaxTolerations {
		return fmt.Errorf("at most %d tolerations allowed", MaxTolerations)
	}
	for i, t := range tolerations {
		if t.Key != "" || t.Operator != TolerationOpExists {
			if err := ValidateLabelKey(t.Key); err != nil {
				return fmt.Errorf("tolerations[%d]: %w", i, err)
			}
		}
		switch t.Operator {
		case "", TolerationOpEqual:
			if err := ValidateLabelValue(t.Value); err != nil {
				return fmt.Errorf("tolerations[%d]: %w", i, err)
			}
		case TolerationOpExists:
			if t.Value != "" {
				return fmt.Errorf("tolerations[%d]: Exists requires an empty value", i)
			}
		default:
			return fmt.Errorf("tolerations[%d]: unknown operator", i)
		}
		if t.Effect != "" && !t.Effect.valid() {
			return fmt.Errorf("tolerations[%d]: unknown effect", i)
		}
	}
	return nil
}

// Tolerates reports whether the toleration matches a single taint.
func (t Toleration) Tolerates(taint NodeTaint) bool {
	if t.Effect != "" && t.Effect != taint.Effect {
		return false
	}
	switch t.Operator {
	case TolerationOpExists:
		return t.Key == "" || t.Key == taint.Key
	case "", TolerationOpEqual:
		return t.Key != "" && t.Key == taint.Key && t.Value == taint.Value
	default:
		return false
	}
}

func (taint NodeTaint) toleratedBy(tolerations []Toleration) bool {
	for _, t := range tolerations {
		if t.Tolerates(taint) {
			return true
		}
	}
	return false
}

// ToleratesAllNoSchedule requires valid inputs and a match for every hard taint.
func ToleratesAllNoSchedule(taints []NodeTaint, tolerations []Toleration) bool {
	if ValidateNodeTaints(taints) != nil || ValidateTolerations(tolerations) != nil {
		return false
	}
	for _, taint := range taints {
		if taint.Effect == TaintEffectNoSchedule && !taint.toleratedBy(tolerations) {
			return false
		}
	}
	return true
}

// UntoleratedPreferNoSchedule counts unmatched soft taints, ranking invalid inputs last.
func UntoleratedPreferNoSchedule(taints []NodeTaint, tolerations []Toleration) int {
	if ValidateNodeTaints(taints) != nil || ValidateTolerations(tolerations) != nil {
		return MaxNodeTaints + 1
	}
	count := 0
	for _, taint := range taints {
		if taint.Effect == TaintEffectPreferNoSchedule && !taint.toleratedBy(tolerations) {
			count++
		}
	}
	return count
}
