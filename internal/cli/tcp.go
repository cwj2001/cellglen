package cli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func runTCP(ctx context.Context, a []string, getProfile func() (profile, error), input io.Reader, mode string, out, diag io.Writer) int {
	const cmd = "tcp forward"
	const usage = "usage: cellglen tcp forward SID PORT [--listen ADDR | --stdio] [--handle FILE]"
	fs := flags(cmd)
	listen := fs.String("listen", "127.0.0.1:0", "")
	stdio := fs.Bool("stdio", false, "")
	handle := fs.String("handle", "", "")
	fail := func(status int, code, hint string, exit int) int {
		r, exit := failed(cmd, code, exit)
		r.HTTPStatus = status
		dst := out
		// Keep stdout clean even if validation failed before parsing --stdio.
		if *stdio || slices.Contains(a, "--stdio") {
			dst = diag
		}
		return renderEnvelopeHint(dst, diag, mode, r, hint, exit)
	}
	if mode != "table" && mode != "json" {
		return fail(0, "unsupported_output", "tcp forward supports -o table or -o json", 2)
	}
	if len(a) > 0 && a[0] != "forward" {
		return fail(0, "unsupported_command", usage, 7)
	}
	if len(a) < 3 || !identifier(a[1]) {
		return fail(0, "invalid_arguments", usage, 2)
	}
	sid := a[1]
	port, err := strconv.ParseUint(a[2], 10, 16)
	if err != nil || port == 0 || port == core.EnvdPort {
		return fail(0, "invalid_arguments", fmt.Sprintf("PORT must be a decimal port in 1..65535 excluding %d", core.EnvdPort), 2)
	}
	if err := fs.Parse(a[3:]); err != nil {
		return fail(0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
	}
	var listenSet bool
	fs.Visit(func(f *flag.Flag) { listenSet = listenSet || f.Name == "listen" })
	if fs.NArg() != 0 || *listen == "" {
		return fail(0, "invalid_arguments", usage, 2)
	}
	if *stdio && listenSet {
		return fail(0, "invalid_arguments", "--listen and --stdio are mutually exclusive", 2)
	}

	p, err := getProfile()
	if err != nil {
		return fail(0, "invalid_profile", errorHint(err), 2)
	}
	path, cached, err := resolveDataHandlePath(*handle, sid)
	if err != nil {
		return fail(0, "invalid_or_foreign_handle", errorHint(err), 2)
	}
	h, err := loadHandle(path, p, sid)
	if err != nil {
		hint := errorHint(err)
		if cached {
			hint = fmt.Sprintf("no valid cached handle for sandbox %s; run 'cellglen sandbox connect %s' or pass --handle <file>", sid, sid)
		}
		return fail(0, "invalid_or_foreign_handle", hint, 2)
	}
	ca, err := trustRead(p.CAFile)
	if err != nil {
		return fail(0, "invalid_trust", errorHint(err), 2)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return fail(0, "invalid_trust", "CA file contains no valid PEM certificate: "+safePathForDiag(p.CAFile), 2)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cmp.Or(p.DataOrigin, p.ManagementOrigin), nil)
	if err != nil {
		return fail(0, "invalid_request", "", 2)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	req.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	req.Header.Set("E2b-Sandbox-Id", sid)
	req.Header.Set("E2b-Sandbox-Port", strconv.FormatUint(port, 10))
	req.Header.Set("X-Access-Token", h.Token)
	target := tcpTarget{
		req:     req,
		addr:    net.JoinHostPort(req.URL.Hostname(), cmp.Or(req.URL.Port(), "443")),
		tls:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: req.URL.Hostname()},
		timeout: time.Duration(cmp.Or(p.Timeout, 30)) * time.Second,
	}
	if *stdio {
		status, code, exit := target.forward(nil, input, out)
		if code != "" {
			return fail(status, code, "", exit)
		}
		return 0
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(0, "listen_failed", "cannot listen on the requested address", 1)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	if mode == "json" {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", Data: map[string]any{"listen": addr, "sandboxID": sid, "port": port}}
		if exit := renderEnvelope(out, diag, mode, r, 0); exit != 0 {
			return exit
		}
	} else if _, err := fmt.Fprintf(diag, "Forwarding %s -> sandbox %s port %d\n", addr, sid, port); err != nil {
		return 1
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	var logMu sync.Mutex
	for {
		local, err := ln.Accept()
		if err != nil {
			canceled := ctx.Err() != nil
			cancel()
			wg.Wait()
			if canceled {
				return 0
			}
			return fail(0, "accept_failed", "", 1)
		}
		wg.Go(func() {
			if _, code, _ := target.forward(local, nil, nil); code != "" && ctx.Err() == nil {
				logMu.Lock()
				fmt.Fprintln(diag, "tcp forward:", code)
				logMu.Unlock()
			}
		})
	}
}

// The bodyless upgrade request and TLS configuration are immutable across dials.
type tcpTarget struct {
	req     *http.Request
	addr    string
	tls     *tls.Config
	timeout time.Duration
}

func (t *tcpTarget) forward(local net.Conn, in io.Reader, out io.Writer) (status int, code string, exit int) {
	if local != nil {
		defer local.Close()
		in, out = local, local
	}
	ctx := t.req.Context()
	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return 0, "data_unavailable", 8
	}
	remote := tls.Client(raw, t.tls)
	defer remote.Close()
	interrupt := func() {
		raw.Close()
		if local != nil {
			local.Close()
		}
	}
	stop := context.AfterFunc(ctx, interrupt)
	defer stop()
	if remote.SetDeadline(time.Now().Add(t.timeout)) != nil || t.req.Write(remote) != nil {
		return 0, "data_unavailable", 8
	}
	br := bufio.NewReader(remote)
	resp, err := http.ReadResponse(br, t.req)
	if err != nil {
		return 0, "invalid_response", 8
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	if status != http.StatusSwitchingProtocols {
		raw.Close() // Don't drain a refusal body before reporting its status.
		return status, "remote_refusal", refusal(status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), guestproxy.TCPTunnelUpgradeProtocol) || resp.Header.Get(guestproxy.HeaderTCPTunnelVersion) != guestproxy.TCPTunnelProtocolVersion {
		return status, "invalid_response", 8
	}
	if remote.SetDeadline(time.Time{}) != nil {
		return status, "data_unavailable", 8
	}

	type result struct {
		fromRemote bool
		err        error
	}
	done := make(chan result, 2)
	pump := func(dst io.Writer, src io.Reader, fromRemote bool) {
		_, err := io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			err = half.CloseWrite()
		}
		done <- result{fromRemote, err}
	}
	go pump(remote, in, false)
	go pump(out, br, true) // br may already contain the peer's first bytes.
	first := <-done
	if first.err != nil {
		interrupt()
	}
	// SSH may keep stdin open indefinitely after the remote peer has finished.
	if local != nil || !first.fromRemote {
		if second := <-done; first.err == nil {
			first = second
		}
	}
	if first.err != nil {
		return status, "stream_failed", 8
	}
	return status, "", 0
}
