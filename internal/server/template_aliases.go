package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type templateAliasesJSON struct {
	seen   bool
	values map[string]string
}

func (a *templateAliasesJSON) UnmarshalJSON(data []byte) error {
	if a.seen {
		return errors.New("duplicate templateAliases field")
	}
	a.seen = true
	if bytes.Equal(data, []byte("null")) {
		return nil
	}
	fields, err := decodeStrictJSONObject(data)
	if err != nil {
		return err
	}
	a.values = make(map[string]string, len(fields))
	for name, raw := range fields {
		var target string
		if err := json.Unmarshal(raw, &target); err != nil {
			return err
		}
		a.values[name] = target
	}
	return nil
}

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

var errTemplateCatalogIncomplete = errors.New("template catalog is incomplete")

// Only fresh user creates (including batch items) and alias discovery may
// substitute a name. Recovery, create intents and failover use resolveTemplate.
func (s *sandboxGateway) resolveUserTemplateAlias(ctx context.Context, requested string) (id, manifest, buildID string, err error) {
	target, configured := s.liveConfig().TemplateAliases[requested]
	if !configured {
		if requested != "code-interpreter-v1" {
			return s.resolveTemplate(ctx, requested)
		}
		target = "code-interpreter"
	}

	// A reservation, even an unfinished one, masks the fallback. Require
	// authoritative absence rather than interpreting a stale cache or an
	// unavailable metadata service as permission to run a different image.
	for index, name := range [...]string{requested, target} {
		rec, err := s.lookupCachedTemplateFresh(ctx, name)
		if err == nil {
			return rec.templateID, rec.manifestSHA256, rec.buildID, rec.publicationError()
		}
		if !errors.Is(err, templatebuild.ErrNotFound) {
			return "", "", "", err
		}
		// A degraded static entry still owns its name. Readiness is a
		// placement decision, not a reason to select a fallback.
		exactStaticExists, catalogComplete := s.router.staticTemplateStatus(name)
		if exactStaticExists {
			return name, "", "", nil
		}
		if index == 0 && !catalogComplete {
			return "", "", "", errTemplateCatalogIncomplete
		}
	}
	// Keep normal placement's distinction between absent and unobserved.
	if configured {
		return target, "", "", nil
	}
	return requested, "", "", nil
}
