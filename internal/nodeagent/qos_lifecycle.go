package nodeagent

import (
	"context"
	"reflect"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/worker"
)

func sameQoSOverride(a, b *qos.WorkloadQoS) bool {
	return a == b || a != nil && b != nil && reflect.DeepEqual(*a, *b)
}

type hostQoSSource interface {
	HostQoS() (qos.WorkloadQoS, error)
}

// The host read may access the filesystem. Call only for fresh admission
// planning, without Agent.mu held.
func readHostQoSRefusal(host hostQoSSource, override qos.WorkloadQoS) string {
	ceiling, err := host.HostQoS()
	if err != nil {
		return "qos_policy_unavailable"
	}
	if override.Exceeds(ceiling) {
		return "qos_exceeds_policy"
	}
	return ""
}

// Resolve as late as possible, including for dequeued creates. The helper
// intersects this result with the current host ceiling before first execution.
func (a *Agent) withLaunchQoS(ctx context.Context, i core.Instance) context.Context {
	var override qos.WorkloadQoS
	if i.QoS != nil {
		override = *i.QoS
	}
	return worker.WithEffectiveQoS(ctx, qos.Clamp(a.templateQoS(i.TemplateID), override))
}
