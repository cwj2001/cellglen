package guestproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A withheld upload must not prevent the final response or keep the input
// connection alive. This uses the actual net/http request body and socket.
func TestServiceUnavailableClosesWithheldUpload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				response := &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("busy\n"))}
				if PrepareServiceUnavailableResponse(w, r, response) {
					defer CloseServiceUnavailableRequest(w, r)
				}
				w.WriteHeader(503)
				io.WriteString(w, "busy\n")
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%s\r\n", framing)
			if err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 503 || string(body) != "busy\n" || !response.Close {
				t.Fatal("withheld upload did not receive final 503 with connection close", err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("refused input connection remained open", err)
			}
		})
	}
}

func TestServiceUnavailableCleanupLeavesOtherResponsesAlone(t *testing.T) {
	body := &refusalBody{}
	r := httptest.NewRequest(http.MethodPost, "/files", body)
	response := &http.Response{StatusCode: 409, Header: make(http.Header)}
	if PrepareServiceUnavailableResponse(httptest.NewRecorder(), r, response) {
		t.Fatal("non-503 response requested input cleanup")
	}
	if body.closed || r.Close || response.Close {
		t.Fatal("non-503 response changed input lifetime")
	}
}

type refusalBody struct{ closed bool }

func (*refusalBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *refusalBody) Close() error           { b.closed = true; return nil }

type refusalUnwrapWriter struct{ http.ResponseWriter }

func (w refusalUnwrapWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestServiceUnavailableOriginalBodyControls(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w = refusalUnwrapWriter{w}
				response := &http.Response{StatusCode: 503, Header: make(http.Header), Body: http.NoBody}
				if PrepareServiceUnavailableResponse(w, r, response) {
					defer CloseServiceUnavailableRequest(w, r)
				}
				w.WriteHeader(503)
				io.WriteString(w, "busy\n")
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err = fmt.Fprintf(conn, "POST /files HTTP/1.1\r\nHost: test\r\n%s\r\n", framing)
			if err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 503 || !response.Close {
				t.Fatal("Unwrap controls did not settle original upload", err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("Unwrap refusal left input alive", err)
			}
		})
	}
}
