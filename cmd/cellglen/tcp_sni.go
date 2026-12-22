package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// runTCPEndpoint takes the arguments after tcp-endpoint. The management key
// stays in its profile file; it is never a command-line argument or output.
func runTCPEndpoint(ctx context.Context, args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("tcp-endpoint", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", os.Getenv("CELLGLEN_CONFIG"), "profile configuration")
	profile := fs.String("profile", os.Getenv("CELLGLEN_PROFILE"), "profile name")
	port := fs.Int("port", 0, "sandbox TCP port")
	ttl := fs.Int("ttl-seconds", 300, "endpoint lifetime in seconds")
	format := fs.String("o", "human", "human or json")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(args[1:len(args):len(args)], args[0])
	}
	if fs.Parse(args) != nil || fs.NArg() != 1 || *port < 1 || *port > 65535 || *port == core.EnvdPort || *ttl < 10 || *ttl > 3600 || (*format != "human" && *format != "json") {
		fmt.Fprintln(diag, "usage: cellglen tcp-endpoint SANDBOX_ID --port PORT [--ttl-seconds 300] [-o json] [--config PATH] [--profile NAME]")
		return 2
	}
	id := fs.Arg(0)
	if _, valid := core.ExecutionIDTag(id); !valid || id[0] != 's' {
		fmt.Fprintln(diag, "invalid sandbox ID")
		return 2
	}
	client, origin, key, err := tcpManagementClient(*config, *profile)
	if err != nil {
		fmt.Fprintln(diag, "invalid management profile, credentials or trust")
		return 2
	}
	defer client.CloseIdleConnections()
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
		switch resp.StatusCode {
		case 401, 403:
			return 3
		case 404:
			return 4
		}
		if resp.StatusCode >= 500 {
			return 8
		}
		return 5
	}
	var endpoint tcpEndpoint
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &endpoint) != nil || !endpoint.valid(id, *port) {
		fmt.Fprintln(diag, "invalid TCP endpoint response")
		return 8
	}
	if *format == "json" {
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

// Read only the management subset of a v1 CLI profile. Never use the data
// origin, sandbox handle, proxy environment or operator mTLS credentials.
func tcpManagementClient(path, profile string) (*http.Client, string, string, error) {
	invalid := errors.New("invalid management configuration")
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, "", "", err
		}
		path = filepath.Join(dir, "cellglen", "config.json")
	}
	var cfg struct {
		Version  int    `json:"version"`
		Current  string `json:"currentProfile"`
		Profiles map[string]struct {
			Origin  string `json:"managementOrigin"`
			KeyFile string `json:"managementKeyFile"`
			CAFile  string `json:"caFile"`
			Timeout int    `json:"requestTimeoutSeconds"`
		} `json:"profiles"`
	}
	data, err := tcpTrustFile(path)
	if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Version != 1 {
		return nil, "", "", invalid
	}
	if profile == "" {
		profile = cfg.Current
	}
	p := cfg.Profiles[profile]
	u, err := url.Parse(p.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || p.Timeout < 0 || p.Timeout > 300 || !filepath.IsAbs(p.KeyFile) {
		return nil, "", "", invalid
	}
	if p.Timeout == 0 {
		p.Timeout = 30
	}
	ca, err := tcpTrustFile(p.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, "", "", invalid
	}
	secret, err := core.ReadPrivateReloadFile(p.KeyFile)
	key := strings.TrimSpace(string(secret))
	clear(secret)
	if err != nil || key == "" || strings.ContainsAny(key, "\r\n\x00") {
		return nil, "", "", invalid
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 64 << 10},
		Timeout: time.Duration(p.Timeout) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, "https://" + u.Host, key, nil
}

func tcpTrustFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid trust path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 1<<20 {
		return nil, errors.New("invalid trust file")
	}
	owner := st.Sys().(*syscall.Stat_t)
	if owner.Nlink != 1 || owner.Uid != 0 && owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("invalid trust file owner")
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}
