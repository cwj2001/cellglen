package guestproxy

import "net/http"

// EnableFullDuplex keeps HTTP/1 response writes from draining and closing the
// incoming body while the relay's outgoing transport still owns its tail read.
// HTTP/2 already permits concurrent request reads and response writes. Wrapped
// HTTP/1 writers must expose the native response control through Unwrap.
func EnableFullDuplex(w http.ResponseWriter, r *http.Request) error {
	if r.ProtoMajor != 1 {
		return nil
	}
	return http.NewResponseController(w).EnableFullDuplex()
}
