package guestproxy

import (
	"net/http"
	"time"
)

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
