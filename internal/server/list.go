package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

type listCursor struct {
	Created int64  `json:"created"`
	ID      string `json:"id"`
	Order   string `json:"order"`
}

func catalogTimestamp(created time.Time) int64 {
	if created.IsZero() {
		return 0 // Startup inventory is ordered by ID and has no public timestamps.
	}
	return created.UnixNano()
}

func (s *sandboxGateway) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	for key := range query {
		switch key {
		case "limit", "state", "metadata", "startedAfter", "template", "order", "nextToken", "includeTerminal":
		default:
			reject(w, 400, "unsupported list filter")
			return
		}
	}
	limit := 100
	if text := query.Get("limit"); text != "" {
		number, err := strconv.Atoi(text)
		if err != nil || number < 1 || number > 1000 {
			reject(w, 400, "invalid list limit")
			return
		}
		limit = number
	}
	order := query.Get("order")
	if order == "" {
		order = "desc"
	}
	if order != "desc" && order != "asc" {
		reject(w, 400, "invalid list order")
		return
	}
	states := map[string]bool{"running": true, "paused": true, "hibernated": true, "remote-hibernated": true}
	if text := query.Get("state"); text != "" {
		states = make(map[string]bool, 4)
		for _, state := range strings.Split(text, ",") {
			switch state {
			case "running", "paused", "hibernated", "remote-hibernated", "queued", "starting", "failed":
				states[state] = true
			default:
				reject(w, 400, "invalid state filter")
				return
			}
		}
	}
	if values, ok := query["includeTerminal"]; ok {
		if len(values) != 1 || values[0] != "true" && values[0] != "false" {
			reject(w, 400, "includeTerminal must be true or false")
			return
		}
		if values[0] == "true" {
			states["failed"] = true
		}
	}
	startsOnly := states["queued"] || states["starting"]
	if startsOnly && states["failed"] {
		reject(w, 400, "startup inventory cannot include failed sandboxes")
		return
	}
	principal := spawnPrincipal(r.Context())
	if principal != nil && startsOnly {
		reject(w, http.StatusForbidden, "startup inventory requires an API key")
		return
	}
	if startsOnly && (states["running"] || states["paused"] || states["hibernated"] || states["remote-hibernated"] ||
		query.Has("metadata") || query.Has("template") || query.Has("startedAfter")) {
		reject(w, 400, "startup inventory supports only queued and starting states, order and pagination")
		return
	}
	var after time.Time
	if text := query.Get("startedAfter"); text != "" {
		value, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			reject(w, 400, "invalid startedAfter filter")
			return
		}
		after = value
	}
	metadata := url.Values{}
	if text := query.Get("metadata"); text != "" {
		value, err := url.ParseQuery(text)
		if err != nil {
			reject(w, 400, "invalid metadata filter")
			return
		}
		for key, values := range value {
			decodedKey, err := url.QueryUnescape(key)
			if err != nil || len(values) != 1 {
				reject(w, 400, "invalid metadata filter")
				return
			}
			decodedValue, err := url.QueryUnescape(values[0])
			if err != nil {
				reject(w, 400, "invalid metadata filter")
				return
			}
			if _, exists := metadata[decodedKey]; exists {
				reject(w, 400, "duplicate metadata filter")
				return
			}
			metadata[decodedKey] = []string{decodedValue}
		}
	}
	var cursor *listCursor
	if text := query.Get("nextToken"); text != "" {
		value, err := base64.RawURLEncoding.DecodeString(text)
		if err != nil || len(value) > 1024 {
			reject(w, 400, "invalid pagination token")
			return
		}
		cursor = &listCursor{}
		if err = json.Unmarshal(value, cursor); err != nil || !identifier.MatchString(cursor.ID) || cursor.Order != order {
			reject(w, 400, "invalid pagination token")
			return
		}
	}
	catalog, err := s.router.catalogWithStatus(r.Context(), startsOnly, states["failed"])
	if err != nil {
		if startsOnly {
			reject(w, http.StatusServiceUnavailable, "incomplete startup inventory")
		} else {
			s.instanceError(w, err)
		}
		return
	}
	if !startsOnly && len(catalog.UnreachableNodes) != 0 {
		w.Header().Set("X-CellGlen-Partial", "true")
		w.Header().Set("X-CellGlen-Unreachable-Nodes", strings.Join(catalog.UnreachableNodes, ","))
	}
	instances := catalog.Instances
	if order == "asc" {
		for i, j := 0, len(instances)-1; i < j; i, j = i+1, j-1 {
			instances[i], instances[j] = instances[j], instances[i]
		}
	}
	output := make([]map[string]any, 0)
	var last core.Instance
	total := 0
	hasNext := false
	var nextToken string
	templateFilter := query.Get("template")
	for _, instance := range instances {
		if principal != nil && !principal.owns(instance) {
			continue
		}
		// The SDK's paused filter includes both hibernated states. Native
		// callers can still select either hibernation state explicitly.
		matchesState := states[instance.State] || states["paused"] && isSuspendedState(instance.State)
		if !matchesState || (!after.IsZero() && instance.CreatedAt.Before(after)) || (templateFilter != "" && templateFilter != instance.TemplateID) {
			continue
		}
		matches := true
		for key, values := range metadata {
			if len(values) != 1 || instance.Metadata[key] != values[0] {
				matches = false
				break
			}
		}
		if !matches {
			continue
		}
		if instance.State == "running" {
			total++
		}
		if cursor != nil {
			timestamp := catalogTimestamp(instance.CreatedAt)
			if order == "desc" && (timestamp > cursor.Created || (timestamp == cursor.Created && instance.ID <= cursor.ID)) {
				continue
			}
			if order == "asc" && (timestamp < cursor.Created || (timestamp == cursor.Created && instance.ID >= cursor.ID)) {
				continue
			}
		}
		if len(output) == limit {
			if !hasNext {
				encoded, _ := json.Marshal(listCursor{Created: catalogTimestamp(last.CreatedAt), ID: last.ID, Order: order})
				nextToken = base64.RawURLEncoding.EncodeToString(encoded)
				hasNext = true
			}
			continue
		}
		if startsOnly {
			output = append(output, map[string]any{"sandboxID": instance.ID, "state": instance.State})
			last = instance
			continue
		}
		row := s.e2bDetails(instance)
		if instance.State == "running" && row["envdVersion"] == nil {
			row["warning"] = "runtime_version_unavailable"
		}
		output = append(output, row)
		last = instance
	}
	if hasNext {
		w.Header().Set("X-Next-Token", nextToken)
	}
	if states["running"] {
		w.Header().Set("X-Total-Running", strconv.Itoa(total))
	}
	writeJSON(w, 200, output)
}
