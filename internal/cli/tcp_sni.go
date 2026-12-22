package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

type tcpEndpoint struct {
	Host        string    `json:"host"`
	Port        uint16    `json:"port"`
	SandboxPort uint16    `json:"sandboxPort"`
	ExpiresAt   time.Time `json:"expiresAt"`
	TLS         bool      `json:"tls"`
}

func runTCPEndpoint(ctx context.Context, args []string, gf globalFlags, out, diag io.Writer) int {
	fs := flags("tcp endpoint")
	port := fs.Int("port", 0, "sandbox TCP port")
	ttl := fs.Int("ttl-seconds", 300, "endpoint lifetime in seconds")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(args[1:len(args):len(args)], args[0])
	}
	if fs.Parse(args) != nil || fs.NArg() != 1 || *port < 1 || *port > 65535 || *port == core.EnvdPort || *ttl < 10 || *ttl > 3600 || (gf.mode != "table" && gf.mode != "json") {
		fmt.Fprintln(diag, "usage: cellglen tcp endpoint SANDBOX_ID --port PORT [--ttl-seconds 300] [-o json] [--config PATH] [--profile NAME]")
		return 2
	}
	id := fs.Arg(0)
	if _, valid := core.ExecutionIDTag(id); !valid || id[0] != 's' {
		fmt.Fprintln(diag, "invalid sandbox ID")
		return 2
	}
	p, err := loadProfile(gf.config, gf.profile)
	if err != nil {
		fmt.Fprintln(diag, "invalid management profile")
		return 2
	}
	client, key, err := newClient(p, "management")
	if err != nil {
		fmt.Fprintln(diag, "invalid management profile, credentials or trust")
		return 2
	}
	defer closeClient(client)
	origin := strings.TrimRight(p.ManagementOrigin, "/")
	body, _ := json.Marshal(map[string]int{"port": *port, "ttlSeconds": *ttl})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v2/sandboxes/"+id+"/tcp-endpoint", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(diag, "invalid management origin")
		return 2
	}
	req.Header.Set("X-API-KEY", key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(diag, "TCP endpoint request failed")
		return 8
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(diag, "TCP endpoint refused (HTTP %d)\n", resp.StatusCode)
		return refusal(resp.StatusCode)
	}
	var endpoint tcpEndpoint
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &endpoint) != nil || !endpoint.valid(id, *port) {
		fmt.Fprintln(diag, "invalid TCP endpoint response")
		return 8
	}
	if gf.mode == "json" {
		err = json.NewEncoder(out).Encode(endpoint)
	} else {
		_, err = fmt.Fprintf(out, "TLS endpoint %s:%d -> sandbox port %d (expires %s)\nredis-cli --tls --sni %s -h %s -p %d\npsql \"host=%s port=%d sslmode=require sslnegotiation=direct\"\n",
			endpoint.Host, endpoint.Port, endpoint.SandboxPort, endpoint.ExpiresAt.Format(time.RFC3339), endpoint.Host, endpoint.Host, endpoint.Port, endpoint.Host, endpoint.Port)
	}
	if err != nil {
		return 1
	}
	return 0
}

func (e tcpEndpoint) valid(id string, port int) bool {
	_, domain, _ := strings.Cut(e.Host, ".")
	auth, err := guestproxy.ParseTCPSNIHost(e.Host, domain, time.Now())
	return err == nil && e.TLS && e.Port != 0 && int(e.SandboxPort) == port && auth.SandboxID == id && auth.Port == e.SandboxPort && auth.ExpUnix == e.ExpiresAt.Unix()
}
