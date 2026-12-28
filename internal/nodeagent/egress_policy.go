package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

func (a *Agent) checkEgressRestore(ctx context.Context, id string, captured egress.Captured, mode string, storage core.Storage) error {
	if !a.hasBrokerRoutes(captured.CredentialRoutes) {
		return egress.ErrIncompatible
	}
	if checker, ok := a.engine.(interface {
		CheckEgressRestore(context.Context, string, egress.Captured, string, core.Storage) error
	}); ok {
		return checker.CheckEgressRestore(ctx, id, captured, mode, storage)
	}
	ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Deny,
		CredentialRoutes: a.brokerRouteNames(),
	}
	return egress.CheckRestore(ceiling, captured)
}

type egressPlanner interface {
	PlanEgress(context.Context, string, egress.Request, string, core.Storage) (egress.Captured, error)
}

func (a *Agent) resolveEgress(ctx context.Context, id string, request egress.Request, mode string, storage core.Storage) (egress.Captured, error) {
	planner, _ := a.engine.(egressPlanner)
	return a.planEgress(ctx, planner, id, request, mode, storage)
}

func (a *Agent) planEgress(ctx context.Context, planner egressPlanner, id string, request egress.Request, mode string, storage core.Storage) (egress.Captured, error) {
	if planner != nil {
		return planner.PlanEgress(ctx, id, request, mode, storage)
	}
	ceiling := egress.Ceiling{
		Version:          egress.SchemaVersion,
		Mode:             egress.Deny,
		CredentialRoutes: a.brokerRouteNames(),
	}
	return egress.Resolve(ceiling, request)
}

func validateRestoreEgressRequest(r egress.Request) ([]string, error) {
	if r.Internet != nil || r.NetworkPresent || len(r.AllowOut) > 0 || len(r.DenyOut) > 0 || len(r.AllowDomains) > 0 || len(r.DenyDomains) > 0 || len(r.Infrastructure) > 0 {
		return nil, errors.New("restore cannot override base egress rules")
	}
	if r.Native != nil {
		if (r.Native.Mode != "" && r.Native.Mode != egress.Deny) || len(r.Native.Rules) > 0 || len(r.Native.Domains) > 0 {
			return nil, errors.New("restore cannot override base egress rules")
		}
		if len(r.CredentialRoutes) > 0 {
			return nil, errors.New("mixed credential route selectors")
		}
		return egress.NormalizeCredentialRoutes(r.Native.CredentialRoutes)
	}
	return egress.NormalizeCredentialRoutes(r.CredentialRoutes)
}
