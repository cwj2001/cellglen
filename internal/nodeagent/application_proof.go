package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

// Native health and storage custody cannot stand in for application readiness.
// This proof only observes the already-running application; it never launches it.
func (a *Agent) proveApplication(ctx context.Context, instance core.Instance) error {
	if proof, ok := a.engine.(interface {
		ProveApplication(context.Context, core.Instance) error
	}); ok {
		return proof.ProveApplication(ctx, instance)
	}
	if runtime, ok := a.engine.(interface {
		TemplateRuntimeFor(string) (imagespec.Manifest, bool)
	}); ok {
		manifest, exists := runtime.TemplateRuntimeFor(instance.TemplateID)
		if !exists {
			return errors.New("application readiness template unavailable")
		}
		if manifest.Launch != nil && manifest.Launch.Mode == imagespec.ApplicationMode {
			return errors.New("application readiness proof unsupported")
		}
		return nil
	}
	if runtime, ok := a.engine.(interface{ TemplateRuntime() imagespec.Manifest }); ok {
		manifest := runtime.TemplateRuntime()
		if manifest.Launch != nil && manifest.Launch.Mode == imagespec.ApplicationMode {
			return errors.New("application readiness proof unsupported")
		}
	}
	return nil
}
