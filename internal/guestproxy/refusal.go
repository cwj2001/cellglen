package guestproxy

import (
	"encoding/json"
	"net/http"
	"time"
)

// TerminalFailureHint is shared by native data and management refusals.
const TerminalFailureHint = "Inspect GET /v2/sandboxes/{id} or /logs for termination details, or DELETE to dismiss."

type refusalJSON struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	ErrorCode string `json:"error_code,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// WriteJSON writes a data-plane refusal without exposing it to shared caches.
func (e Error) WriteJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	body := refusalJSON{Code: e.Status, Message: e.Message, ErrorCode: e.ErrorCode}
	if e.IsTerminalFailure() {
		body.Hint = TerminalFailureHint
	}
	_ = json.NewEncoder(w).Encode(body)
}

// ParseTerminalRefusal checks a body from a pinned relay refusal, not a
// forwarded guest response. The caller bounds and retains the body.
func ParseTerminalRefusal(status int, body []byte) *Error {
	if status != http.StatusGone {
		return nil
	}
	var refusal refusalJSON
	if json.Unmarshal(body, &refusal) != nil || refusal.Code != status || refusal.ErrorCode == "" {
		return nil
	}
	return &Error{Status: status, Message: refusal.Message, ErrorCode: refusal.ErrorCode}
}

// PrepareServiceUnavailableResponse marks final 503 responses whose original
// incoming upload needs settlement. It must not close that input here: doing so
// can cancel the request context and truncate an unfinished upstream 503 body.
// A guest-generated 503 can follow effects; this is not a pre-execution marker.
func PrepareServiceUnavailableResponse(w http.ResponseWriter, r *http.Request, response *http.Response) bool {
	if response.StatusCode != http.StatusServiceUnavailable || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	if r.ProtoMajor == 1 {
		// net/http skips its pre-response request-body drain when sending
		// Connection: close, so even a withheld upload can receive the reply.
		w.Header().Set("Connection", "close")
		response.Header.Set("Connection", "close")
		r.Close = true
		response.Close = true
	}
	return true
}

// CloseServiceUnavailableRequest settles a prepared original upload only after
// the proxy has finished copying its upstream response. Supported servers expose
// native response controls or an Unwrap chain. Missing controls abort cleanup,
// but cannot guarantee bounded cleanup by an opaque embedding server: net/http
// can still close its original body while unwinding an aborted handler.
func CloseServiceUnavailableRequest(w http.ResponseWriter, r *http.Request) {
	controller := http.NewResponseController(w)
	// Flush copied response data before a read deadline can cancel the incoming
	// context. HTTP/1 finishes framing on handler return; HTTP/2 input Close only
	// breaks its input pipe, leaving handler completion to send END_STREAM.
	flushErr := controller.Flush()
	if r.ProtoMajor == 1 {
		if err := controller.SetReadDeadline(time.Now()); err != nil {
			panic(http.ErrAbortHandler)
		}
		_ = r.Body.Close()
		if err := controller.SetReadDeadline(time.Time{}); err != nil {
			panic(http.ErrAbortHandler)
		}
	} else {
		// HTTP/2 closes only this input stream, without HTTP/1's body drain.
		_ = r.Body.Close()
	}
	if flushErr != nil {
		panic(http.ErrAbortHandler)
	}
}
