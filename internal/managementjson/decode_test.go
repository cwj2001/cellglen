package managementjson

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testAllowance = 100 * time.Millisecond

func inputServer(t *testing.T, h2 bool, accepted *atomic.Int32) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var value struct {
			Value string `json:"value"`
		}
		if Decode(w, WithAllowance(r, testAllowance), &value, 1024) != nil {
			http.Error(w, "invalid_request", 400)
			return
		}
		accepted.Add(1)
		if value.Value == "long" {
			io.WriteString(w, "first\n")
			w.(http.Flusher).Flush()
			time.Sleep(3 * testAllowance)
		}
		io.WriteString(w, "last\n")
	}))
	s.EnableHTTP2 = h2
	if h2 {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

func TestIngestionRealTransport(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			var accepted atomic.Int32
			s := inputServer(t, h2, &accepted)
			client := s.Client()
			client.Timeout = 2 * time.Second
			for _, scenario := range []struct {
				name, prefix string
				slow         bool
			}{
				{"incomplete", `{"value":`, false},
				{"withheldEOF", `{"value":"complete"}`, false},
				{"slowFragments", `{"value":"`, true},
				{"malformedWithRemainder", `!`, false},
				{"trailingWithRemainder", `{} {}`, false},
				{"oversizeWithRemainder", `{"value":"` + strings.Repeat("x", 2048), false},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					reader, writer := io.Pipe()
					defer reader.Close()
					defer writer.Close()
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					request, _ := http.NewRequestWithContext(ctx, "POST", s.URL, reader)
					started := time.Now()
					go func() {
						if _, err := io.WriteString(writer, scenario.prefix); err != nil {
							return
						}
						if scenario.slow {
							ticker := time.NewTicker(testAllowance / 5)
							defer ticker.Stop()
							for {
								select {
								case <-ctx.Done():
									return
								case <-ticker.C:
									if _, err := io.WriteString(writer, "x"); err != nil {
										return
									}
								}
							}
						}
					}()
					response, err := client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(response.Body)
					response.Body.Close()
					if err != nil || response.StatusCode != 400 || string(body) != "invalid_request\n" || ctx.Err() != nil || time.Since(started) > 8*testAllowance {
						t.Fatalf("input refusal not server bounded: status=%d body=%q err=%v context=%v elapsed=%s", response.StatusCode, body, err, ctx.Err(), time.Since(started))
					}
					if h2 && response.ProtoMajor != 2 {
						t.Fatal("HTTP/2 not negotiated")
					}
					if !h2 && !response.Close {
						t.Fatal("failed HTTP/1 input remained reusable")
					}
					if accepted.Load() != 0 {
						t.Fatal("invalid input reached acceptance")
					}
				})
			}
		})
	}
}

func TestHTTP2IngestionSiblingIsolation(t *testing.T) {
	var accepted atomic.Int32
	s := inputServer(t, true, &accepted)
	client := s.Client()
	client.Timeout = 2 * time.Second
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var first, sibling net.Conn
	request, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { first = info.Conn }}), "POST", s.URL, reader)
	written := make(chan struct{})
	go func() { io.WriteString(writer, `{}`); close(written) }()
	done := make(chan error, 1)
	go func() {
		response, err := client.Do(request)
		if err == nil {
			_, err = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode != 400 {
				err = fmt.Errorf("status=%d", response.StatusCode)
			}
		}
		done <- err
	}()
	<-written
	checkSibling := func() {
		t.Helper()
		r, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { sibling = info.Conn }}), "POST", s.URL, strings.NewReader(`{}`))
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || response.ProtoMajor != 2 || first == nil || first != sibling {
			t.Fatalf("sibling lost: err=%v status=%d sameConn=%v", err, response.StatusCode, first == sibling)
		}
	}
	checkSibling()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkSibling()
	if accepted.Load() != 2 {
		t.Fatal("timed-out stream accepted")
	}
}

func TestHTTP1SuccessfulInputResetsDeadline(t *testing.T) {
	var accepted atomic.Int32
	s := inputServer(t, false, &accepted)
	conn, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(conn)
	for _, input := range []string{`{"value":"long"}`, `{}`} {
		fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s", len(input), input)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || response.Close || !strings.HasSuffix(string(body), "last\n") {
			t.Fatalf("valid input deadline escaped to response/keepalive: %v %d %q", err, response.StatusCode, body)
		}
		// A new request on the same connection starts after the old allowance.
		time.Sleep(2 * testAllowance)
	}
	if accepted.Load() != 2 {
		t.Fatal("keepalive request not accepted")
	}
}

type failingDeadlineWriter struct {
	*httptest.ResponseRecorder
	calls int
	reset bool
}

func (w *failingDeadlineWriter) SetReadDeadline(d time.Time) error {
	w.calls++
	if !w.reset || d.IsZero() {
		return errors.New("unsupported test deadline")
	}
	return nil
}

func TestDeadlineSupportIsRequiredBeforeAcceptance(t *testing.T) {
	for _, reset := range []bool{false, true} {
		w := &failingDeadlineWriter{ResponseRecorder: httptest.NewRecorder(), reset: reset}
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{}`))
		err := Decode(w, WithAllowance(r, time.Second), &struct{}{}, 1024)
		if err == nil {
			t.Fatal("deadline failure accepted")
		}
	}
}

func TestAllowanceDefaultsAndBoundsSeconds(t *testing.T) {
	if got, err := Allowance(0); err != nil || got != 10*time.Second {
		t.Fatalf("default allowance: %s, %v", got, err)
	}
	const largestDuration = time.Duration(1<<63 - 1)
	maxSeconds := int64(largestDuration / time.Second)
	maxInt := int64(^uint(0) >> 1)
	largest := int(min(maxSeconds, maxInt))
	if got, err := Allowance(largest); err != nil || got != time.Duration(largest)*time.Second {
		t.Fatalf("largest representable allowance: %s, %v", got, err)
	}
	if _, err := Allowance(-1); err == nil {
		t.Fatal("negative allowance accepted")
	}
	if maxSeconds < maxInt {
		if _, err := Allowance(int(maxSeconds + 1)); err == nil {
			t.Fatal("overflowing allowance accepted")
		}
	}
}

func TestHTTP2SuccessfulInputAllowsLongResponse(t *testing.T) {
	var accepted atomic.Int32
	server := inputServer(t, true, &accepted)
	client := server.Client()
	client.Timeout = time.Second
	result, err := client.Post(server.URL, "application/json", strings.NewReader(`{"value":"long"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(result.Body)
	result.Body.Close()
	if err != nil || result.ProtoMajor != 2 || string(body) != "first\nlast\n" || accepted.Load() != 1 {
		t.Fatalf("successful H2 ingestion limited response: proto=%s body=%q err=%v", result.Proto, body, err)
	}
}
