package server

import (
	"container/list"
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

const (
	ociRefTTL              = 5 * time.Second
	ociRefLookupTimeout    = 2 * time.Second
	maxOCIRefsCacheEntries = 8192
)

type ociRefEntry struct {
	digest     string
	templateID string
	buildID    string
	observed   time.Time
	seq        uint64
	elem       *list.Element
}

type ociReadFlight struct {
	count     int
	maxTicket uint64
}

func ociLookupGroupKey(ref ociLookup) string {
	return ref.image + "|" + ref.key.Arch + "|" + ref.key.GeometryKey()
}

// A canceled waiter must not cancel another caller's lookup or reservation.
func (s *sandboxGateway) ociWorkContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	parent := s.wakeBaseCtx
	if parent == nil {
		parent = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(parent, timeout)
}

func (s *sandboxGateway) forgetOCIRefLookups(keys []string, omitForgetKey string) {
	for _, key := range keys {
		if key != omitForgetKey {
			s.ociRefLookupGroup.Forget(key)
		}
	}
}

func (s *sandboxGateway) deleteOCIRefLocked(ref ociLookup) bool {
	entry, ok := s.ociRefsCache[ref]
	if ok {
		s.ociRefsOrder.Remove(entry.elem)
		delete(s.ociRefsCache, ref)
	}
	return ok
}

func (s *sandboxGateway) putOCIRefLocked(ref ociLookup, entry ociRefEntry) {
	if s.ociRefsCache == nil {
		s.ociRefsCache = make(map[ociLookup]ociRefEntry)
	}
	if old, ok := s.ociRefsCache[ref]; ok {
		entry.elem = old.elem
		s.ociRefsOrder.MoveToBack(entry.elem)
	} else {
		if len(s.ociRefsCache) >= maxOCIRefsCacheEntries {
			s.deleteOCIRefLocked(s.ociRefsOrder.Front().Value.(ociLookup))
		}
		entry.elem = s.ociRefsOrder.PushBack(ref)
	}
	s.ociRefsCache[ref] = entry
}

func (c *cachedTemplate) holdsOCIRef(templateID, buildID string) bool {
	return c != nil && c.templateID == templateID && c.buildID == buildID &&
		(c.status == templatebuild.StatusReady || c.status == templatebuild.StatusBuilding)
}

// Verify both the durable mapping and the publication. An arbitrary template
// with the right name is not necessarily a pure image build.
func lookupImageBuild(key templatebuild.OCITemplateKey, mapped string, lookup func(string) (cachedTemplate, error)) (cachedTemplate, error) {
	id, err := templatebuild.ComputeOCITemplateID(key)
	if err != nil || mapped != "" && mapped != id {
		return cachedTemplate{}, templatebuild.ErrConflict
	}
	rec, err := lookup(id)
	if err != nil {
		return cachedTemplate{}, err
	}
	if !rec.matchesOCI(id, key) {
		return cachedTemplate{}, templatebuild.ErrConflict
	}
	return rec, nil
}

func (s *sandboxGateway) cachedImageBuild(ctx context.Context, key templatebuild.OCITemplateKey, mapped, omitForgetKey string) (cachedTemplate, error) {
	return lookupImageBuild(key, mapped, func(id string) (cachedTemplate, error) {
		return s.lookupCachedTemplate(ctx, id, omitForgetKey)
	})
}

func (s *sandboxGateway) cachedImageBuildFresh(ctx context.Context, key templatebuild.OCITemplateKey, mapped string) (cachedTemplate, error) {
	return lookupImageBuild(key, mapped, func(id string) (cachedTemplate, error) {
		return s.lookupCachedTemplateFresh(ctx, id)
	})
}

// Inside the import lock neither a ready cache hit nor a flight started before
// the lock was acquired proves what the previous lock holder published.
func (s *sandboxGateway) cachedImageFresh(ctx context.Context, ref ociLookup) (cachedTemplate, error) {
	var rec cachedTemplate
	var err error
	if ref.key.ManifestDigest != "" {
		rec, err = s.cachedImageBuildFresh(ctx, ref.key, "")
	}
	if ref.key.ManifestDigest == "" || errors.Is(err, templatebuild.ErrNotFound) {
		rec, err = s.readOCIRef(ctx, ref)
	}
	if err == nil {
		// Future callers must not join a miss observed before the import lock.
		s.ociRefLookupGroup.Forget(ociLookupGroupKey(ref))
	}
	return rec, err
}

func (s *sandboxGateway) readOCIRef(ctx context.Context, ref ociLookup) (cachedTemplate, error) {
	metadata, ok := s.templateMetadata.(ociMetadata)
	if !ok {
		return cachedTemplate{}, templatebuild.ErrNotFound
	}
	// Track the newest ticket until *all* readers finish, even if its entry
	// has already left the bounded cache by the time an older read returns.
	s.managedNamesMu.Lock()
	observed, startGen := s.ociNow(), s.ociRefsGen
	s.ociRefSeq++
	ticket := s.ociRefSeq
	if s.ociReadFlights == nil {
		s.ociReadFlights = make(map[ociLookup]*ociReadFlight)
	}
	f := s.ociReadFlights[ref]
	if f == nil {
		f = new(ociReadFlight)
		s.ociReadFlights[ref] = f
	}
	f.count++
	f.maxTicket = ticket
	s.managedNamesMu.Unlock()
	defer func() {
		s.managedNamesMu.Lock()
		f.count--
		if f.count == 0 {
			delete(s.ociReadFlights, ref)
		}
		s.managedNamesMu.Unlock()
	}()

	key := ref.key
	digest, mapped, mappedBuildID, err := metadata.LookupOCIRef(ctx, ref.image, key.Arch, key.GeometryKey())
	if err != nil {
		return cachedTemplate{}, err
	}
	key.ManifestDigest = digest
	rec, err := s.cachedImageBuildFresh(ctx, key, mapped)
	if err != nil {
		return cachedTemplate{}, err
	}
	// A deletion between the two reads also deleted the mapping. A new
	// build of the same digest is not evidence that the tag still points here.
	if mappedBuildID != rec.buildID {
		return cachedTemplate{}, templatebuild.ErrNotFound
	}
	if rec.status == templatebuild.StatusReady || rec.status == templatebuild.StatusBuilding {
		s.cacheImageRefFromRead(ref, digest, rec.templateID, rec.buildID, observed, startGen, ticket)
	}
	return rec, nil
}

func (s *sandboxGateway) cacheImageRefFromRead(ref ociLookup, digest, templateID, buildID string, observed time.Time, startGen, ticket uint64) {
	s.managedNamesMu.Lock()
	defer s.managedNamesMu.Unlock()
	if !s.cacheTemplates || ref.key.ManifestDigest == digest || s.ociRefsGen != startGen {
		return
	}
	if f := s.ociReadFlights[ref]; f == nil || f.maxTicket != ticket || s.ociRefsCache[ref].seq > ticket {
		return
	}
	if !s.ociNow().Before(observed.Add(ociRefTTL)) || !s.managedNames[templateID].holdsOCIRef(templateID, buildID) {
		return
	}
	s.putOCIRefLocked(ref, ociRefEntry{digest: digest, templateID: templateID, buildID: buildID, observed: observed, seq: ticket})
}

// Return the ready projection and the mapping in one observation. A mapping
// alone (e.g. a building reservation) still needs a publication check.
func (s *sandboxGateway) cachedImageRef(ref ociLookup) (*cachedTemplate, ociRefEntry) {
	if !s.cacheTemplates {
		return nil, ociRefEntry{}
	}
	s.managedNamesMu.RLock()
	defer s.managedNamesMu.RUnlock()
	entry, ok := s.ociRefsCache[ref]
	if !ok || !s.ociNow().Before(entry.observed.Add(ociRefTTL)) {
		return nil, ociRefEntry{}
	}
	key := ref.key
	key.ManifestDigest = entry.digest
	cur := s.managedNames[entry.templateID]
	if cur != nil && cur.status == templatebuild.StatusReady && cur.buildID == entry.buildID && cur.matchesOCI(entry.templateID, key) {
		return cur, entry
	}
	return nil, entry
}

// A tag is never resolved at the registry on the create hot path.
func (s *sandboxGateway) cachedImage(ctx context.Context, ref ociLookup) (cachedTemplate, error) {
	if err := ctx.Err(); err != nil {
		return cachedTemplate{}, err
	}
	if ref.key.ManifestDigest != "" {
		// A platform digest is its own key. An index pin needs a child mapping.
		rec, err := s.cachedImageBuild(ctx, ref.key, "", "")
		if !errors.Is(err, templatebuild.ErrNotFound) {
			return rec, err
		}
	}
	if ready, _ := s.cachedImageRef(ref); ready != nil {
		return *ready, nil
	}
	groupKey := ociLookupGroupKey(ref)
	result := s.ociRefLookupGroup.DoChan(groupKey, func() (any, error) {
		work, cancel := s.ociWorkContext(ctx, ociRefLookupTimeout)
		defer cancel()
		ready, cached := s.cachedImageRef(ref)
		if ready != nil {
			return *ready, nil
		}
		if cached.digest != "" {
			key := ref.key
			key.ManifestDigest = cached.digest
			// An inner miss may evict the mapping, but must not forget this
			// flight: it owns the single authoritative repair below.
			rec, err := s.cachedImageBuild(work, key, "", groupKey)
			if err == nil && rec.holdsOCIRef(cached.templateID, cached.buildID) {
				return rec, nil
			}
			if err != nil && !errors.Is(err, templatebuild.ErrNotFound) && !errors.Is(err, templatebuild.ErrConflict) {
				return cachedTemplate{}, err
			}
			s.managedNamesMu.Lock()
			if cur, ok := s.ociRefsCache[ref]; ok && cur.seq == cached.seq {
				s.deleteOCIRefLocked(ref)
				s.ociRefsGen++
			}
			s.managedNamesMu.Unlock()
		}
		return s.readOCIRef(work, ref)
	})
	select {
	case <-ctx.Done():
		return cachedTemplate{}, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return cachedTemplate{}, r.Err
		}
		return r.Val.(cachedTemplate), nil
	}
}
