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
	rec, err := s.lookupManagedTemplate(ctx, id)
	if err != nil {
		return rec, err
	}
	if rec.Spec.TemplateID != id || rec.Status != templatebuild.StatusReady || rec.ManifestSHA256 != manifest || manifest == "" || rec.BundleSHA256 == "" || rec.BuildID == "" {
		return rec, templatebuild.ErrNotReady
	}
	return rec, nil
}

// Node-owned downloads need the same deletion replay evidence as eager sync.
func (s *sandboxGateway) recordLazyInstall(ctx context.Context, n *executionNode, rec templatebuild.BuildRecord) error {
	if _, ok := n.service.(nodeagent.TemplateSyncService); !ok {
		return templatebuild.ErrNotReady
	}
	if metadata, ok := s.templateMetadata.(templateNodeWorkStore); ok {
		err := metadata.RecordTemplateInstall(ctx, rec, n.config.ID)
		if !errors.Is(err, templatebuild.ErrConflict) || rec.Status != templatebuild.StatusBuilding || rec.ManifestSHA256 != "" {
			return err
		}
		// Publication can win between queue selection and recording delivery.
		// Reprove only that exact generation, never today's tag or a rebuild.
		current, err := s.templateMetadata.LookupTemplate(ctx, rec.Spec.TemplateID)
		if err != nil {
			return err
		}
		if current.Status != templatebuild.StatusReady || current.Spec.TemplateID != rec.Spec.TemplateID || current.BuildID != rec.BuildID {
			return templatebuild.ErrConflict
		}
		return metadata.RecordTemplateInstall(ctx, current, n.config.ID)
	}
	return nil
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
			}
			r.triedCount = copy(r.tried[:], excluded)
		}
		return d.capacityCandidate(ctx, r)
	}
	d.mu.RLock()
	eligible := make(labelScores)
	for _, n := range d.byID {
		if !r.labels.allows(n) || slices.Contains(excluded, n) {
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
	return d.selectCandidate(ctx, "", true, excluded, eligible, r.tolerations)
}
