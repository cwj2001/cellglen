package core

import (
	"maps"
	"slices"
)

// Placement contains only hard scheduling constraints. It travels with the
// private execution identity, never in caller-controlled guest metadata.
type Placement struct {
	Labels      map[string]string  `json:"requiredLabels,omitempty"`
	Expressions []LabelRequirement `json:"requiredExpressions,omitempty"`
}

type LabelRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

const MaxPlacementConstraints = 16

func (p Placement) IsZero() bool { return len(p.Labels)+len(p.Expressions) == 0 }

func sameRequirement(a, b LabelRequirement) bool {
	return a.Key == b.Key && a.Operator == b.Operator && slices.Equal(a.Values, b.Values)
}

func (p Placement) Equal(q Placement) bool {
	return maps.Equal(p.Labels, q.Labels) && slices.EqualFunc(p.Expressions, q.Expressions, sameRequirement)
}

// With combines an inherited placement with additional snapshot-create
// constraints. Never let a child weaken its source's relocation requirements.
func (p Placement) With(q Placement) (Placement, bool) {
	if q.IsZero() {
		return p, true
	}
	if p.IsZero() {
		return q, true
	}
	out := Placement{Labels: maps.Clone(p.Labels), Expressions: slices.Clone(p.Expressions)}
	if len(q.Labels) != 0 && out.Labels == nil {
		out.Labels = make(map[string]string, len(q.Labels))
	}
	for k, v := range q.Labels {
		if prior, ok := p.Labels[k]; ok && prior != v {
			return Placement{}, false
		}
		out.Labels[k] = v
	}
	for _, r := range q.Expressions {
		if !slices.ContainsFunc(out.Expressions, func(old LabelRequirement) bool { return sameRequirement(old, r) }) {
			out.Expressions = append(out.Expressions, r)
		}
	}
	return out, len(out.Labels)+len(out.Expressions) <= MaxPlacementConstraints
}
