package observability

import (
	"net/http"
	"strings"
)

// PrometheusAPIKey accepts a single X-API-KEY or a GET-only ServiceMonitor
// bearer credential. Never choose between two supplied authentication forms.
func PrometheusAPIKey(r *http.Request) []string {
	keys, hasKey := r.Header["X-Api-Key"]
	authorization, hasAuthorization := r.Header["Authorization"]
	if !hasAuthorization {
		if len(keys) != 1 || keys[0] == "" {
			return nil
		}
		return keys
	}
	// The ServeMux GET pattern also matches HEAD; leave bearer GET-only.
	if hasKey || len(authorization) != 1 || r.Method != http.MethodGet {
		return nil
	}
	scheme, key, ok := strings.Cut(authorization[0], " ")
	key = strings.TrimLeft(key, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || key == "" || strings.ContainsAny(key, " \t\r\n,") {
		return nil
	}
	return []string{key}
}
