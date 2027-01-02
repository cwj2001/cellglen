package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type volumeMount struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (s *sandboxGateway) notImplemented(w http.ResponseWriter, r *http.Request) {
	reject(w, http.StatusNotImplemented, "endpoint is not implemented in this CellGlen version")
}

func (s *sandboxGateway) unmatched(w http.ResponseWriter, r *http.Request) {
	reject(w, http.StatusNotFound, "not found")
}

// Dispatch by field presence, not value: a malformed native operation must
// never become an implicit connect. Each handler retains its strict schema.
func (s *sandboxGateway) e2bResume(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if managementjson.DecodeOptional(w, r, &raw, 64<<10) != nil {
		reject(w, http.StatusBadRequest, "invalid resume request")
		return
	}
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	fields, err := decodeStrictJSONObject(raw)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid resume request")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	if _, native := fields["operationID"]; native {
		s.resume(w, r)
		return
	}
	s.connect(w, r)
}

// e2bPause implements E2B v2.55.0 POST /sandboxes/{id}/pause (204, 409 if already paused).
func (s *sandboxGateway) e2bPause(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Memory *bool `json:"memory"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &request); err != nil {
			reject(w, 400, "invalid pause request")
			return
		}
	}
	if request.Memory != nil && !*request.Memory {
		reject(w, 400, "filesystem-only pause is not supported")
		return
	}
	level := "resident"
	if hdr := strings.TrimSpace(r.Header.Get("X-CellGlen-Suspend-Level")); hdr != "" {
		if hdr != "resident" && hdr != "hibernate" && hdr != "remote" {
			reject(w, 400, "invalid suspend level")
			return
		}
		level = hdr
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	current, err := node.service.Instance(r.Context(), id)
	if s.rejectIfFailed(w, current, err) {
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	service, ok := node.service.(nodeagent.SuspensionService)
	if !ok {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	if current.State == "paused" || current.State == "hibernated" || current.State == "remote-hibernated" {
		reject(w, http.StatusConflict, "sandbox is already paused")
		return
	}
	operation, ok := suspensionOperation(w, r, node)
	if !ok {
		return
	}
	instance, err := service.Suspend(r.Context(), id, level, operation)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	wantState := "paused"
	switch level {
	case "hibernate":
		wantState = "hibernated"
	case "remote":
		wantState = "remote-hibernated"
	}
	if !completedSuspension(instance, id, wantState, node.info.Owner) {
		s.operationError(w, &nodeagent.Error{Code: "unknown"}, "sandbox pause failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// e2bCreateSnapshot implements E2B v2.55.0 POST /sandboxes/{id}/snapshots -> 201 SnapshotInfo.
func (s *sandboxGateway) e2bCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name   string `json:"name"`
		Memory *bool  `json:"memory"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &request); err != nil {
			reject(w, 400, "invalid snapshot request")
			return
		}
	}
	if request.Memory != nil && !*request.Memory {
		reject(w, 400, "filesystem-only snapshots are not supported")
		return
	}
	if strings.TrimSpace(request.Name) != "" {
		reject(w, 400, "named snapshot aliases are not supported in this CellGlen version")
		return
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	operation, err := core.NewExecutionID(node.info.RouteTag, true)
	if err != nil {
		reject(w, 503, "snapshot identity unavailable")
		return
	}
	snapshot, err := node.service.Capture(r.Context(), id, operation)
	if err != nil {
		s.operationError(w, err, "snapshot capture failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"snapshotID": snapshot.ID,
		"names":      []string{snapshot.ID},
	})
}

func (d *executionRouter) snapshotCatalog(ctx context.Context) ([]core.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	nodes := d.nodes()
	jobs := make(chan *executionNode)
	type result struct {
		items []core.Snapshot
		err   error
	}
	results := make(chan result, len(nodes))
	var workers sync.WaitGroup
	count := min(8, len(nodes))
	for range count {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for n := range jobs {
				var items []core.Snapshot
				cursor := ""
				var err error
				for {
					var page nodeagent.SnapshotPage
					page, err = n.service.Snapshots(ctx, nodeagent.CatalogRequest{Cursor: cursor, Limit: 256})
					if err != nil {
						break
					}
					items = append(items, page.Items...)
					if page.NextCursor == "" {
						if !page.Complete {
							err = errors.New("incomplete snapshot catalog")
						}
						break
					}
					if page.NextCursor <= cursor {
						err = errors.New("non-advancing snapshot catalog")
						break
					}
					cursor = page.NextCursor
					if ctx.Err() != nil {
						err = ctx.Err()
						break
					}
				}
				results <- result{items, err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, n := range nodes {
			select {
			case jobs <- n:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { workers.Wait(); close(results) }()
	var out []core.Snapshot
	for range len(nodes) {
		select {
		case r, ok := <-results:
			if !ok {
				goto done
			}
			if r.err == nil {
				out = append(out, r.items...)
			}
		case <-ctx.Done():
			goto done
		}
	}
done:
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

type snapshotCursor struct {
	Created int64  `json:"created"`
	ID      string `json:"id"`
}

// e2bListSnapshots implements E2B v2.55.0 GET /snapshots -> 200 SnapshotInfo[] + X-Next-Token.
func (s *sandboxGateway) e2bListSnapshots(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit := 100
	if text := query.Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > 1000 {
			reject(w, 400, "invalid snapshot list limit")
			return
		}
		limit = n
	}
	sandboxFilter := query.Get("sandboxID")
	nameFilter := query.Get("name")
	var cursor *snapshotCursor
	if text := query.Get("nextToken"); text != "" {
		raw, err := base64.RawURLEncoding.DecodeString(text)
		if err != nil || len(raw) > 1024 {
			reject(w, 400, "invalid pagination token")
			return
		}
		cursor = &snapshotCursor{}
		if json.Unmarshal(raw, cursor) != nil || !identifier.MatchString(cursor.ID) {
			reject(w, 400, "invalid pagination token")
			return
		}
	}
	snapshots, err := s.router.snapshotCatalog(r.Context())
	if err != nil {
		s.instanceError(w, err)
		return
	}
	output := make([]map[string]any, 0)
	var last core.Snapshot
	var nextToken string
	for _, snap := range snapshots {
		if snap.State != "ready" {
			continue
		}
		if sandboxFilter != "" && snap.SourceID != sandboxFilter {
			continue
		}
		if nameFilter != "" && snap.ID != nameFilter {
			continue
		}
		if cursor != nil {
			ts := snap.CreatedAt.UnixNano()
			if ts > cursor.Created || (ts == cursor.Created && snap.ID <= cursor.ID) {
				continue
			}
		}
		if len(output) == limit {
			encoded, _ := json.Marshal(snapshotCursor{Created: last.CreatedAt.UnixNano(), ID: last.ID})
			nextToken = base64.RawURLEncoding.EncodeToString(encoded)
			break
		}
		output = append(output, map[string]any{
			"snapshotID": snap.ID,
			"names":      []string{snap.ID},
		})
		last = snap
	}
	if nextToken != "" {
		w.Header().Set("X-Next-Token", nextToken)
	}
	writeJSON(w, http.StatusOK, output)
}

// e2bDeleteTemplateOrSnapshot implements E2B v2.55.0 DELETE /templates/{templateID}
// (used by Sandbox.deleteSnapshot(snapshotId)).
func (s *sandboxGateway) e2bDeleteTemplateOrSnapshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("templateID")
	if core.IsSnapshotID(id) {
		node, err := s.router.resolve(id)
		if err == nil {
			err = node.service.RemoveSnapshot(r.Context(), id)
		}
		if err != nil {
			s.instanceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.deleteTemplateV3(w, r)
}

// restoreFromE2BCreate handles E2B Sandbox.create(snapshotId) on both create routes.
func (s *sandboxGateway) restoreFromE2BCreate(w http.ResponseWriter, r *http.Request, snapshotID string, request createRequest, trace *phasetrace.Recorder) {
	if request.unsupportedOverrides() {
		reject(w, 400, "IAM, MCP and pause/resume overrides are not supported")
		return
	}
	// The snapshot fixes these values. Reject changes before placement,
	// secret resolution or binding an idempotency key to an execution.
	if request.QoS != nil {
		reject(w, http.StatusBadRequest, "snapshot restore cannot override qos")
		return
	}
	if len(request.Metadata) != 0 || len(request.EnvVars) != 0 || request.AllowInternet != nil || request.Network != nil || request.Egress != nil {
		reject(w, 400, "snapshot restore cannot override metadata, envVars, allow_internet_access, network or egress")
		return
	}
	seconds, err := s.timeout(request.Timeout)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}
	storageMode, bindingID, err := s.resolveStorageSelection(request.StorageMode, request.StorageBindingID, request.VolumeMounts, true)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}

	selection := trace.Start(phasetrace.CategoryCreate, "placement")
	var node *executionNode
	if entry := keyedEntry(r.Context()); entry != nil && entry.replaying {
		var complete func()
		node, complete, err = s.router.boundCreateNode(entry, false)
		selection.End()
		if err != nil {
			s.rejectCapacity(w, "snapshot owner unavailable")
			return
		}
		defer complete()
		if tag, ok := core.ExecutionIDTag(snapshotID); !ok || tag != node.info.RouteTag {
			s.instanceError(w, nodeagent.ErrNotFound)
			return
		}
	} else {
		node, err = s.router.resolve(snapshotID)
		selection.End()
		if err != nil {
			s.instanceError(w, err)
			return
		}
		// Only fresh admissions compete for placement. A replay is already
		// pinned to the same snapshot, request fingerprint and incarnation.
		s.router.mu.RLock()
		matches := request.NodeSelector == nil || request.NodeSelector.Matches(s.router.effectiveNodeLabels(node, s.cfg.NodeLabels[node.config.ID]))
		allowed := s.router.byID[node.config.ID] == node && s.router.allowsScheduling(node, request.Tolerations)
		sharedDirsAllowed := node.info.AllowsSharedDirs(request.SharedDirs)
		s.router.mu.RUnlock()
		if !sharedDirsAllowed {
			reject(w, http.StatusConflict, "snapshot owner does not permit the requested shared directories")
			return
		}
		if !matches {
			s.creationError(w, ErrNoMatchingLabelNode)
			return
		}
		if !allowed {
			s.rejectCapacity(w, "no accepting execution node")
			return
		}
	}
	seconds, done, allowed := s.admitScopedCreate(w, r.Context(), node, request.Timeout, seconds)
	if !allowed {
		return
	}
	if done != nil {
		defer done()
	}
	command, err := s.createRequestFor(r, node, "", seconds, "")
	if err != nil {
		recordWriteError(w, err)
		reject(w, 503, "sandbox identity unavailable")
		return
	}
	request.applyLifecycle(&command)
	command.Placement = request.NodeSelector.requiredPlacement()
	command.Deterministic = request.Deterministic
	command.StorageMode = storageMode
	command.StorageBindingID = bindingID
	command.Volumes = request.Volumes
	command.SharedDirs = request.SharedDirs
	var release func()
	if tracker := s.router.burstTracker(node.config.ID); tracker != nil {
		release = tracker.Acquire(node.config.ID, time.Now())
	}
	call := trace.Start(phasetrace.CategoryCreate, "node_restore")
	instance, err := node.service.RestoreSandbox(r.Context(), snapshotID, command)
	call.End()
	if release != nil {
		release()
	}
	if command.Async && instance.State == "failed" {
		s.rejectFailedCreate(w, keyedEntry(r.Context()), instance, err)
		return
	}
	if err != nil {
		if needsOrphanReclaim(r.Context(), err) {
			s.reclaimOrphanedExecution(node, command.ID)
		}
		s.creationError(w, err)
		return
	}
	if needsOrphanReclaim(r.Context(), nil) {
		s.reclaimOrphanedExecution(node, command.ID)
		return
	}
	s.writeCreateResponse(w, r, instance, "restore:"+command.OperationID, "")
}

// e2bFork implements E2B v2.55.0 POST /sandboxes/{id}/fork -> 201 SandboxForkResult[].
func (s *sandboxGateway) e2bFork(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Count   *int `json:"count"`
		Timeout *int `json:"timeout"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &request); err != nil {
			reject(w, 400, "invalid fork request")
			return
		}
	}
	count := 1
	if request.Count != nil {
		count = *request.Count
	}
	if count < 1 || count > 20 {
		reject(w, 400, "fork count must be between 1 and 20")
		return
	}
	seconds, err := s.timeout(request.Timeout)
	if err != nil {
		reject(w, 400, err.Error())
		return
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	source, err := node.service.Instance(r.Context(), id)
	if s.rejectIfFailed(w, source, err) {
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if !s.router.admits(node) {
		s.rejectCapacity(w, "no accepting execution node")
		return
	}
	seconds, done, allowed := s.admitScopedCreate(w, r.Context(), node, request.Timeout, seconds)
	if !allowed {
		return
	}
	if done != nil {
		defer done()
	}
	snapOp, err := core.NewExecutionID(node.info.RouteTag, true)
	if err != nil {
		reject(w, 503, "snapshot identity unavailable")
		return
	}
	snap, err := node.service.Capture(r.Context(), id, snapOp)
	if err != nil {
		// snapOp is an internal temporary snapshot never disclosed to the
		// caller; reclaim it on any non-NotAccepted failure (including lost
		// completion replies) so failed forks cannot leak snapshot slots.
		if !nodeagent.NotAccepted(err) {
			s.reclaimOrphanedSnapshot(node, snapOp)
		}
		s.operationError(w, err, "sandbox fork capture failed")
		return
	}
	defer func() {
		s.reclaimOrphanedSnapshot(node, snap.ID)
	}()
	if r.Context().Err() != nil {
		return
	}

	results := make([]map[string]any, count)
	created := make([]observability.RuntimeEvent, count)
	sem := make(chan struct{}, min(count, s.cfg.forkConcurrency()))
	var wg sync.WaitGroup
	for idx := range count {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-r.Context().Done():
				results[idx] = map[string]any{"error": map[string]any{"code": 503, "message": "sandbox fork cancelled"}}
				return
			}
			cmd, idErr := s.requestFor(node, seconds)
			if idErr != nil {
				results[idx] = map[string]any{"error": map[string]any{"code": 503, "message": "sandbox identity unavailable"}}
				return
			}
			cmd.TemplateID = ""
			inst, rErr := node.service.RestoreSandbox(r.Context(), snap.ID, cmd)
			if rErr != nil {
				if needsOrphanReclaim(r.Context(), rErr) {
					s.reclaimOrphanedExecution(node, cmd.ID)
				}
				status, msg := classifyForkError(rErr)
				if nodeagent.NotAccepted(rErr) {
					s.recordCapacityRejection()
				}
				results[idx] = map[string]any{"error": map[string]any{"code": status, "message": msg}}
				return
			}
			if r.Context().Err() != nil {
				s.reclaimOrphanedExecution(node, cmd.ID)
				results[idx] = map[string]any{"error": map[string]any{"code": 503, "message": "sandbox fork cancelled"}}
				return
			}
			desc, ok := s.descriptor(inst, false)
			if !ok {
				s.reclaimOrphanedExecution(node, cmd.ID)
				results[idx] = map[string]any{"error": map[string]any{"code": 502, "message": "sandbox runtime metadata unavailable"}}
				return
			}
			created[idx] = creationEvent(&inst)
			results[idx] = map[string]any{"sandbox": desc}
		}(idx)
	}
	wg.Wait()
	canceled := r.Context().Err() != nil
	for _, child := range created {
		if child.SandboxID == "" {
			continue
		}
		if canceled {
			s.reclaimOrphanedExecution(node, child.SandboxID)
		} else if sink := s.currentSink(); sink != nil {
			sink.Emit(child)
		}
	}
	if !canceled {
		writeJSON(w, http.StatusCreated, results)
	}
}

func classifyForkError(err error) (int, string) {
	if nodeagent.NotAccepted(err) {
		return http.StatusServiceUnavailable, "sandbox fork capacity unavailable"
	}
	if errors.Is(err, nodeagent.ErrNotFound) {
		return http.StatusNotFound, "sandbox not found"
	}
	if errors.Is(err, nodeagent.ErrConflict) {
		return http.StatusConflict, "sandbox operation in progress"
	}
	return http.StatusBadGateway, "sandbox fork failed; outcome unknown"
}

// e2bMetrics implements E2B v2.55.0 GET /sandboxes/{id}/metrics -> 200 SandboxMetric[].
func (s *sandboxGateway) e2bMetrics(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	instance, err := node.service.Instance(r.Context(), id)
	if s.rejectIfFailed(w, instance, err) {
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if instance.State != "running" {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	target, transport, err := node.service.DataTarget(ctx, instance.ID, instance.AccessToken, core.EnvdPort)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	u := target
	u.Path = strings.TrimRight(u.Path, "/") + "/metrics"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		reject(w, 502, "metrics request failed")
		return
	}
	req.Header.Set("E2b-Sandbox-Id", instance.ID)
	req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
	req.Header.Set("X-Access-Token", instance.AccessToken)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		reject(w, 502, "sandbox metrics unavailable")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		reject(w, 502, "sandbox metrics unavailable")
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		reject(w, 502, "sandbox metrics unreadable")
		return
	}
	var raw struct {
		TS         int64   `json:"ts"`
		CPUCount   int     `json:"cpu_count"`
		CPUUsedPct float64 `json:"cpu_used_pct"`
		MemTotal   uint64  `json:"mem_total"`
		MemUsed    uint64  `json:"mem_used"`
		MemCache   uint64  `json:"mem_cache"`
		DiskTotal  uint64  `json:"disk_total"`
		DiskUsed   uint64  `json:"disk_used"`
	}
	if json.Unmarshal(body, &raw) != nil {
		reject(w, 502, "sandbox metrics invalid")
		return
	}
	ts := raw.TS
	if ts == 0 {
		ts = time.Now().UTC().Unix()
	}
	writeJSON(w, http.StatusOK, []map[string]any{{
		"timestamp":     time.Unix(ts, 0).UTC().Format(time.RFC3339),
		"timestampUnix": ts,
		"cpuCount":      raw.CPUCount,
		"cpuUsedPct":    raw.CPUUsedPct,
		"memTotal":      raw.MemTotal,
		"memUsed":       raw.MemUsed,
		"memCache":      raw.MemCache,
		"diskTotal":     raw.DiskTotal,
		"diskUsed":      raw.DiskUsed,
	}})
}

// e2bTemplates implements E2B v2.55.0 GET /v2/templates -> 200 Template[].
func (s *sandboxGateway) e2bTemplates(w http.ResponseWriter, r *http.Request) {
	catalog, builds, err := s.visibleTemplates(r.Context(), true)
	if err != nil && len(catalog.Templates) == 0 {
		templateBuildError(w, err)
		return
	}
	now := time.Now().UTC()
	out := make([]map[string]any, 0, len(catalog.Templates))
	v3 := r.URL.Path == "/v3/templates"
	aliases := make(map[string][]string)
	for name, rec := range builds {
		if name != rec.Spec.TemplateID {
			aliases[rec.Spec.TemplateID] = append(aliases[rec.Spec.TemplateID], name)
		}
	}
	for _, entry := range catalog.Templates {
		if entry.degradedOnly && !v3 {
			continue
		}
		buildID := entry.staticBuildID()
		names := aliases[entry.TemplateID]
		if len(names) == 0 {
			names = []string{entry.TemplateID}
		} else {
			sort.Strings(names)
		}
		created, updated := now, now
		build := builds[entry.TemplateID]
		managed := entry.matchesBuild(build)
		if managed {
			buildID = build.BuildID
			created, updated = build.CreatedAt, build.UpdatedAt
		}
		row := map[string]any{
			"templateID":    entry.TemplateID,
			"buildID":       buildID,
			"cpuCount":      entry.CPUCount,
			"memoryMB":      entry.MemoryMB,
			"diskSizeMB":    entry.DiskSizeMB,
			"public":        true,
			"aliases":       names,
			"names":         names,
			"readyNodes":    entry.ReadyNodes,
			"createdAt":     created.Format(time.RFC3339),
			"updatedAt":     updated.Format(time.RFC3339),
			"createdBy":     nil,
			"lastSpawnedAt": nil,
			"spawnCount":    0,
			"buildCount":    1,
			"buildStatus":   "uploaded",
			"envdVersion":   "0.10.0+cellglen.native1",
		}
		if v3 {
			row["managed"] = managed
			if managed {
				addTemplateSummary(row, build.Spec)
				if len(build.Spec.Tags) > 0 {
					row["tags"] = build.Spec.Tags
				}
			}
		}
		if v3 && entry.LoadError != "" {
			row["loadError"] = entry.LoadError
			row["unavailableNodes"] = entry.UnavailableNodes
			if entry.degradedOnly {
				row["buildStatus"] = "error"
			}
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, out)
}

// e2bTemplateAlias implements E2B v2.55.0 GET /templates/aliases/{alias} (Template.exists()).
func (s *sandboxGateway) e2bTemplateAlias(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	if alias == "" {
		reject(w, http.StatusNotFound, "template not found")
		return
	}
	if core.IsSnapshotID(alias) {
		node, err := s.router.resolve(alias)
		if err == nil {
			if snap, serr := node.service.Snapshot(r.Context(), alias); serr == nil && snap.State == "ready" {
				writeJSON(w, http.StatusOK, map[string]any{"templateID": snap.ID, "public": false})
				return
			}
		}
		reject(w, http.StatusNotFound, "template not found")
		return
	}
	resolved, _, _, err := s.resolveUserTemplateAlias(r.Context(), alias)
	if errors.Is(err, templatebuild.ErrNotReady) || errors.Is(err, templatebuild.ErrDeleting) {
		reject(w, http.StatusNotFound, "template not found")
		return
	}
	if err != nil {
		templateBuildError(w, err)
		return
	}
	catalog, _, err := s.visibleTemplates(r.Context(), true)
	for _, entry := range catalog.Templates {
		// An unrelated static entry remains discoverable during an outage,
		// but a partial namespace never authorizes alias substitution.
		if entry.TemplateID == resolved && !entry.degradedOnly && (err == nil || resolved == alias) {
			writeJSON(w, http.StatusOK, map[string]any{"templateID": entry.TemplateID, "public": true, "readyNodes": entry.ReadyNodes})
			return
		}
	}
	if err != nil {
		templateBuildError(w, err)
		return
	}
	reject(w, http.StatusNotFound, "template not found")
}

// e2bNetworkView projects CellGlen's captured egress policy into E2B's SandboxNetworkConfig shape.
func e2bNetworkView(captured egress.Captured) map[string]any {
	allowOut := make([]string, 0, len(captured.Effective)+len(captured.Domains))
	seen := make(map[string]struct{}, len(captured.Effective)+len(captured.Domains))
	addAllow := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			allowOut = append(allowOut, v)
		}
	}
	for _, rule := range captured.Effective {
		addAllow(rule.CIDR.String())
	}
	for _, d := range captured.Domains {
		addAllow(d.Domain)
	}
	out := map[string]any{
		"allowPublicTraffic": false,
	}
	if len(allowOut) > 0 {
		out["allowOut"] = allowOut
	}
	if len(captured.BrokerHosts) > 0 {
		rulesView := make(map[string][]map[string]any, len(captured.BrokerHosts))
		for _, host := range captured.BrokerHosts {
			rulesView[host] = []map[string]any{{"transform": map[string]any{"headers": map[string]string{}}}}
		}
		out["rules"] = rulesView
	}
	if len(allowOut) == 0 && !captured.HasBroker() {
		out["denyOut"] = []string{"0.0.0.0/0"}
	}
	return out
}

func (s *sandboxGateway) resolveStorageSelection(mode, bindingID string, mounts []volumeMount, optional bool) (string, string, error) {
	if len(mounts) > 0 {
		if mode != "" || bindingID != "" {
			return "", "", errors.New("volumeMounts cannot be combined with storageMode or storageBindingID")
		}
		if len(mounts) > 1 {
			return "", "", errors.New("only a single /dataset volume mount is supported")
		}
		m := mounts[0]
		cleanPath := strings.TrimRight(m.Path, "/")
		if m.Name == "" || cleanPath != "/dataset" {
			return "", "", errors.New("volumeMounts only supports mounting a configured storage binding at /dataset")
		}
		mode, bindingID = "binding", m.Name
	}
	if optional && mode == "" && bindingID == "" {
		return "", "", nil
	}
	return s.selectFreshStorage(mode, bindingID)
}
