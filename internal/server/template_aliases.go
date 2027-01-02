package server

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

// ValidateTemplateAliases keeps operator aliases single-hop and separate from
// snapshot IDs, which select restore rather than fresh admission.
func ValidateTemplateAliases(aliases map[string]string) error {
	if len(aliases) > 64 {
		return errors.New("templateAliases supports at most 64 entries")
	}
	for name, target := range aliases {
		if !core.ValidStaticTemplateID(name) || !core.ValidStaticTemplateID(target) {
			return errors.New("templateAliases requires valid template names and IDs")
		}
		if _, chained := aliases[target]; chained {
			return errors.New("templateAliases cannot contain self-maps or chains")
		}
	}
	return nil
}

// Only fresh user creates (including batch items) and alias discovery may
// substitute a name. Recovery, create intents and failover use resolveTemplate.
func (s *sandboxGateway) resolveUserTemplateAlias(ctx context.Context, requested string) (id, manifest, buildID string, err error) {
	target, configured := s.cfg.TemplateAliases[requested]
	if !configured {
		if requested != "code-interpreter-v1" {
			return s.resolveTemplate(ctx, requested)
		}
		target = "code-interpreter"
	}

	// A reservation, even an unfinished one, masks the fallback. Require
	// authoritative absence rather than interpreting a stale cache or an
	// unavailable metadata service as permission to run a different image.
	for _, name := range [...]string{requested, target} {
		rec, err := s.lookupCachedTemplateFresh(ctx, name)
		if err == nil {
			return rec.templateID, rec.manifestSHA256, rec.buildID, rec.publicationError()
		}
		if !errors.Is(err, templatebuild.ErrNotFound) {
			return "", "", "", err
		}
		// A degraded static entry still owns its name. Readiness is a
		// placement decision, not a reason to select a fallback.
		if s.router.hasTemplateName(name, "") {
			return name, "", "", nil
		}
	}
	// Keep normal placement's distinction between absent and unobserved.
	if configured {
		return target, "", "", nil
	}
	return requested, "", "", nil
}
