package server

import (
	"net/http"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

func prefersAsync(r *http.Request) bool {
	for _, value := range r.Header.Values("Prefer") {
		for preference := range strings.SplitSeq(value, ",") {
			name, _, _ := strings.Cut(preference, ";")
			if strings.EqualFold(strings.TrimSpace(name), "respond-async") {
				return true
			}
		}
	}
	return false
}

func asyncRequested(r *http.Request) bool {
	return prefersAsync(r) || r.URL.RawQuery != "" && r.URL.Query().Get("async") == "true"
}

func acceptedHeaders(w http.ResponseWriter, r *http.Request, location string) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Retry-After", "1")
	if prefersAsync(r) {
		w.Header().Set("Preference-Applied", "respond-async")
	}
}

// Admission supplies credentials and provisional times, never a fabricated
// envd version. The node publishes its canonical lease and version at ready.
func (s *sandboxGateway) writeCreateResponse(w http.ResponseWriter, r *http.Request, i core.Instance, operationKey string) {
	if asyncRequested(r) {
		result := s.details(i)
		result["envdAccessToken"] = i.AccessToken
		acceptedHeaders(w, r, "/v2/sandboxes/"+i.ID)
		writeJSON(w, http.StatusAccepted, result)
		return
	}
	if s.writeDescriptor(w, http.StatusCreated, i, false, operationKey) {
		s.sandboxCreated(&i)
	}
}
