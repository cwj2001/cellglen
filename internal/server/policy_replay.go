package server

import (
	"context"
	"errors"
	"slices"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

var (
	errPolicyFullReplay = errors.New("policy rollback requires full replay")
	errPolicyReplayEnd  = errors.New("policy replay reached target")
	errInvalidPolicyLog = errors.New("invalid policy history")
)

// replayPolicyLog follows the active history backward, then applies only its
// declarations in order. A rollback jumps to a historical prefix, even when
// that prefix itself ends in a rollback or a publication-only refresh.
func replayPolicyLog(entries []controlstreams.PolicyLogEntry) (controlstreams.Heads, error) {
	for i := range entries {
		p := &entries[i]
		// Revisions start at one and are contiguous, so a target revision is
		// also the exclusive slice end of its historical prefix.
		if p.Revision != uint64(i)+1 || p.RollbackToRevision != 0 && controlstreams.ValidatePolicy(p.PolicyBundle) != nil {
			return nil, errInvalidPolicyLog
		}
	}
	end := len(entries)
	var suffixes [][]controlstreams.PolicyLogEntry
	for i := end - 1; i >= 0; i-- {
		if target := entries[i].RollbackToRevision; target != 0 {
			if i+1 < end {
				suffixes = append(suffixes, entries[i+1:end])
			}
			end = int(target)
			i = end
		}
	}
	heads := make(controlstreams.Heads)
	apply := func(span []controlstreams.PolicyLogEntry) {
		for i := range span {
			if !span[i].RefreshOnly {
				heads.Put(span[i].PolicyBundle)
			}
		}
	}
	apply(entries[:end])
	for _, suffix := range slices.Backward(suffixes) {
		apply(suffix)
	}
	return heads, nil
}

// A zero target reads through the current head. Read and replay in separate
// phases so neither path can reenter the database with a SQLite cursor open.
func (s *Server) replayStoredPolicies(ctx context.Context, through uint64) (controlstreams.Heads, controlstreams.PolicyBundle, error) {
	var entries []controlstreams.PolicyLogEntry
	err := s.policy.db.VisitPolicies(ctx, s.cfg.ClusterID, 0, func(p controlstreams.PolicyLogEntry) error {
		entries = append(entries, p)
		if p.Revision == through {
			return errPolicyReplayEnd
		}
		return nil
	})
	if err != nil && !errors.Is(err, errPolicyReplayEnd) {
		return nil, controlstreams.PolicyBundle{}, err
	}
	if len(entries) == 0 || uint64(len(entries)) < through {
		return nil, controlstreams.PolicyBundle{}, errInvalidPolicyLog
	}
	heads, err := replayPolicyLog(entries)
	return heads, entries[len(entries)-1].PolicyBundle, err
}
