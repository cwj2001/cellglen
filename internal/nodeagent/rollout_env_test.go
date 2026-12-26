package nodeagent

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/envd"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestForkGuestProcessEnvironment(t *testing.T) {
	guest := envd.NewServer(envd.Config{IsNotFC: true, CgroupRoot: t.TempDir()})
	defer guest.Close()
	server := httptest.NewServer(guest.Handler())
	defer server.Close()
	init := httptest.NewRecorder()
	guest.Handler().ServeHTTP(init, httptest.NewRequest("POST", "/init", bytes.NewBufferString(`{"accessToken":"fork-token","envVars":{"CELLGLEN_ROLLOUT_SEED":"old"}}`)))
	if init.Code != 204 {
		t.Fatal(init.Code)
	}
	tr := newGuestTransport(1)
	defer tr.CloseIdleConnections()
	defaults := map[string]string{"CELLGLEN_ROLLOUT_SEED": "42", "CELLGLEN_ROLLOUT_BRANCH": "3"}
	for _, codec := range []string{"json", "proto"} {
		for _, clear := range []bool{false, true} {
			dir := t.TempDir()
			const script = `printf '%s:%s' "$CELLGLEN_ROLLOUT_SEED" "$CELLGLEN_ROLLOUT_BRANCH" > result`
			var frame bytes.Buffer
			frame.Write(make([]byte, 5))
			if codec == "json" {
				frame.Bytes()[0] = 1
				gz := gzip.NewWriter(&frame)
				mustOK(t, json.NewEncoder(gz).Encode(envd.StartRequest{Process: &envd.ProcessConfig{Cmd: "/bin/sh", Args: []string{"-c", script}, Cwd: &dir, ClearEnv: clear}}))
				mustOK(t, gz.Close())
			} else {
				p := protowire.AppendString([]byte{10}, "/bin/sh")
				p = protowire.AppendString(append(p, 18), "-c")
				p = protowire.AppendString(append(p, 18), script)
				p = protowire.AppendString(append(p, 34), dir)
				if clear {
					p = append(p, 40, 1)
				}
				frame.Write(protowire.AppendBytes([]byte{10}, p))
			}
			binary.BigEndian.PutUint32(frame.Bytes()[1:], uint32(frame.Len()-5))
			r, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/process.Process/Start", &frame)
			mustOK(t, err)
			r.Header.Set("Content-Type", "application/connect+"+codec)
			r.Header.Set("Connect-Content-Encoding", "gzip")
			r.Header.Set("X-Access-Token", "fork-token")
			r.SetBasicAuth("root", "")
			resp, err := tr.roundTripFor("child", r, defaults, false)
			mustOK(t, err)
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			mustOK(t, err)
			got, err := os.ReadFile(filepath.Join(dir, "result"))
			want := "42:3"
			if clear {
				want = ":"
			}
			if err != nil || string(got) != want {
				t.Fatalf("%s clear=%t, status=%d: process read %q, want %q: %v", codec, clear, resp.StatusCode, got, want, err)
			}
		}
	}
}
