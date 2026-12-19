package server

import (
	"encoding/base64"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type listCursor struct {
	Created int64  `json:"created"`
	ID      string `json:"id"`
	Order   string `json:"order"`
}

func (s *sandboxGateway) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	for key := range query {
		switch key {
		case "limit", "state", "metadata", "startedAfter", "template", "order", "nextToken":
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
			if state != "running" && state != "paused" && state != "hibernated" && state != "remote-hibernated" {
				reject(w, 400, "invalid state filter")
				return
			}
			states[state] = true
		}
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
	instances, err := s.router.catalog(r.Context())
	if err != nil {
		s.instanceError(w, err)
		return
	}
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
		if instance.State != "running" && instance.State != "paused" && instance.State != "hibernated" && instance.State != "remote-hibernated" {
			continue
		}
		if !states[instance.State] || (!after.IsZero() && instance.CreatedAt.Before(after)) || (templateFilter != "" && templateFilter != instance.TemplateID) {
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
			timestamp := instance.CreatedAt.UnixNano()
			if order == "desc" && (timestamp > cursor.Created || (timestamp == cursor.Created && instance.ID <= cursor.ID)) {
				continue
			}
			if order == "asc" && (timestamp < cursor.Created || (timestamp == cursor.Created && instance.ID >= cursor.ID)) {
				continue
			}
		}
		if len(output) == limit {
			// Validate even rows beyond this page without allocating descriptors
			// that will not be returned.
			if instance.State == "running" {
				if _, ok := instance.EnvdVersion(); !ok {
					reject(w, http.StatusConflict, versionUnavailableMessage(instance, ""))
					return
				}
			}
			if !hasNext {
				encoded, _ := json.Marshal(listCursor{Created: last.CreatedAt.UnixNano(), ID: last.ID, Order: order})
				nextToken = base64.RawURLEncoding.EncodeToString(encoded)
				hasNext = true
			}
			continue
		}
		details, ok := s.descriptor(instance, true)
		if !ok {
			reject(w, http.StatusConflict, versionUnavailableMessage(instance, ""))
			return
		}
		output = append(output, details)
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
