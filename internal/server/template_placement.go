package server

import (
	"context"
	"errors"
	"slices"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func buildProfile(spec templatebuild.BuildSpec) imagespec.Profile {
	return imagespec.Profile{CPUCount: spec.CPUCount, MemoryMB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB}
}

func syncRequest(rec templatebuild.BuildRecord) *nodeagent.TemplateSyncRequest {
	return &nodeagent.TemplateSyncRequest{TemplateID: rec.Spec.TemplateID, BuildID: rec.BuildID, ManifestSHA256: rec.ManifestSHA256, BundleSHA256: rec.BundleSHA256}
}

func (s *sandboxGateway) readyPublication(ctx context.Context, id, manifest string) (templatebuild.BuildRecord, error) {
	c, err := s.lookupCachedTemplate(ctx, id, "")
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	if c.templateID != id || c.status != templatebuild.StatusReady || c.manifestSHA256 != manifest || manifest == "" || c.bundleSHA256 == "" || c.buildID == "" {
		return c.record(), templatebuild.ErrNotReady
	}
	return c.record(), nil
}

// Node-owned downloads need the same deletion replay evidence as eager sync.
func (s *sandboxGateway) recordLazyInstall(ctx context.Context, n *executionNode, rec templatebuild.BuildRecord) error {
	if _, ok := n.service.(nodeagent.TemplateSyncService); !ok {
		return templatebuild.ErrNotReady
	}
	metadata, ok := s.templateMetadata.(templateNodeWorkStore)
	if !ok {
		return nil
	}
	err := metadata.RecordTemplateInstall(ctx, rec, n.config.ID)
	if errors.Is(err, templatebuild.ErrConflict) && rec.Status == templatebuild.StatusBuilding && rec.ManifestSHA256 == "" {
		// Publication can win between queue selection and recording delivery.
		// Reprove only that exact generation, never today's tag or a rebuild.
		current, lookupErr := s.templateMetadata.LookupTemplate(ctx, rec.Spec.TemplateID)
		if lookupErr != nil {
			return lookupErr
		}
		if current.Status != templatebuild.StatusReady || current.Spec.TemplateID != rec.Spec.TemplateID || current.BuildID != rec.BuildID {
			return templatebuild.ErrConflict
		}
		rec = current
		err = metadata.RecordTemplateInstall(ctx, rec, n.config.ID)
	}
	if errors.Is(err, templatebuild.ErrConflict) && rec.Status == templatebuild.StatusReady && rec.ManifestSHA256 != "" {
		s.invalidateManagedTemplate(rec.Spec.TemplateID, rec.ManifestSHA256, rec.BuildID)
	}
	return err
}

// Select on the build's geometry, never the profile of an unrelated warm
// template. The ordinary selectors still own taints, leases, pressure, node
// policies, spillover exclusions and advisory selection accounting.
func (d *executionRouter) candidateForProfile(ctx context.Context, spec templatebuild.BuildSpec, r *capacityRequest, excluded []*executionNode) (*executionNode, func(), error) {
	if d.placementProfile == "capacity-v1" {
		if !r.syncProfile {
			*r = capacityRequest{
				templateID: spec.TemplateID, profile: buildProfile(spec), syncProfile: true,
				labels: r.labels, tolerations: r.tolerations, p2c: r.p2c, async: r.async, storage: r.storage,
				requiresPlaceholderSubstitutions: r.requiresPlaceholderSubstitutions,
			}
			r.triedCount = copy(r.tried[:], excluded)
		}
		return d.capacityCandidate(ctx, r)
	}
	d.mu.RLock()
	eligible := make(labelScores)
	for _, n := range d.byID {
		if r.requiresPlaceholderSubstitutions && !n.supportsPlaceholderSubstitutions() ||
			!r.labels.allows(n) || slices.Contains(excluded, n) {
			continue
		}
		if _, ok := n.service.(nodeagent.TemplateSyncService); !ok {
			continue
		}
		h := &n.heartbeat
		if n.config.MaxInstances > 0 && h.ActiveInstances >= n.config.MaxInstances ||
			h.MemoryPoolBytes > 0 && uint64(spec.MemoryMB)<<20 > h.MemoryPoolBytes ||
			h.CPUCapacityMilli > 0 && int64(spec.CPUCount)*1000 > h.CPUCapacityMilli {
			continue
		}
		eligible[n] = r.labels[n]
	}
	d.mu.RUnlock()
	if len(eligible) == 0 {
		return nil, nil, errors.New("no compatible template sync node")
	}
	return d.selectCandidate(ctx, "", true, excluded, eligible, r.tolerations, r.requiresPlaceholderSubstitutions)
}
