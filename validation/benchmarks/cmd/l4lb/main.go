package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type backend struct {
	addr    string
	healthy atomic.Bool
	conns   atomic.Int64
	fails   atomic.Int64
}

type pool struct {
	name       string
	listenAddr string
	probePath  string
	backends   []*backend
	rr         atomic.Uint64
	total      atomic.Int64
	retries    atomic.Int64
	failed     atomic.Int64
	httpClient *http.Client
}

func (p *pool) probeAll() {
	var wg sync.WaitGroup
	for _, b := range p.backends {
		wg.Add(1)
		go func(b *backend) {
			defer wg.Done()
			url := fmt.Sprintf("https://%s%s", b.addr, p.probePath)
			resp, err := p.httpClient.Get(url)
			if err != nil {
				b.healthy.Store(false)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			b.healthy.Store(resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent)
		}(b)
	}
	wg.Wait()
}

func (p *pool) startHealthChecks() {
	p.probeAll()
	go func() {
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			p.probeAll()
		}
	}()
}

func (p *pool) dialHealthy() (net.Conn, *backend, error) {
	n := len(p.backends)
	start := int(p.rr.Add(1) - 1)
	dialer := &net.Dialer{Timeout: 800 * time.Millisecond, KeepAlive: 30 * time.Second}
	var lastErr error
	attempts := 0
	for i := 0; i < n; i++ {
		b := p.backends[(start+i)%n]
		if !b.healthy.Load() {
			continue
		}
		if attempts > 0 {
			p.retries.Add(1)
		}
		attempts++
		c, err := dialer.Dial("tcp", b.addr)
		if err == nil {
			b.conns.Add(1)
			return c, b, nil
		}
		b.healthy.Store(false)
		b.fails.Add(1)
		lastErr = err
	}
	// Fallback: try any backend in case health check is slightly stale during recovery
	for i := 0; i < n; i++ {
		b := p.backends[(start+i)%n]
		c, err := dialer.Dial("tcp", b.addr)
		if err == nil {
			b.conns.Add(1)
			return c, b, nil
		}
		lastErr = err
	}
	p.failed.Add(1)
	if lastErr == nil {
		lastErr = fmt.Errorf("no healthy backends in pool %s", p.name)
	}
	return nil, nil, lastErr
}

func (p *pool) serve() error {
	ln, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return err
	}
	log.Printf("[%s] L4 TLS-passthrough LB listening on %s -> %d backends (probe=%s)", p.name, p.listenAddr, len(p.backends), p.probePath)
	go func() {
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				log.Printf("[%s] accept err: %v", p.name, err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			p.total.Add(1)
			go func(cc net.Conn) {
				defer cc.Close()
				upConn, _, err := p.dialHealthy()
				if err != nil {
					return
				}
				defer upConn.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				copySide := func(dst, src net.Conn) {
					defer wg.Done()
					_, _ = io.Copy(dst, src)
					if tc, ok := dst.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}
				go copySide(upConn, cc)
				go copySide(cc, upConn)
				wg.Wait()
			}(clientConn)
		}
	}()
	return nil
}

func main() {
	caFile := flag.String("ca", "", "CA PEM file for HTTPS health checks")
	ctrlListen := flag.String("ctrl-listen", "0.0.0.0:19440", "controller LB listen")
	ctrlBackends := flag.String("ctrl-backends", "127.0.0.1:19443,127.0.0.1:19444,127.0.0.1:19447,127.0.0.1:19448", "comma-separated controller backends")
	gwListen := flag.String("gw-listen", "0.0.0.0:19441", "gateway LB listen")
	gwBackends := flag.String("gw-backends", "127.0.0.1:19445,127.0.0.1:19449", "comma-separated gateway backends")
	adminListen := flag.String("admin", "127.0.0.1:19499", "admin status listen")
	flag.Parse()

	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	if *caFile != "" {
		pemBytes, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatalf("read CA %s: %v", *caFile, err)
		}
		cp := x509.NewCertPool()
		if !cp.AppendCertsFromPEM(pemBytes) {
			log.Fatalf("invalid CA PEM %s", *caFile)
		}
		tlsCfg = &tls.Config{RootCAs: cp}
	}
	httpClient := &http.Client{
		Timeout: 900 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			DisableKeepAlives: true,
		},
	}

	makePool := func(name, listen, probe, csv string) *pool {
		var bs []*backend
		for _, s := range strings.Split(csv, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				bs = append(bs, &backend{addr: s})
			}
		}
		return &pool{name: name, listenAddr: listen, probePath: probe, backends: bs, httpClient: httpClient}
	}

	cp := makePool("ctrl", *ctrlListen, "/readyz", *ctrlBackends)
	gp := makePool("gw", *gwListen, "/healthz", *gwBackends)
	cp.startHealthChecks()
	gp.startHealthChecks()
	if err := cp.serve(); err != nil {
		log.Fatalf("ctrl LB: %v", err)
	}
	if err := gp.serve(); err != nil {
		log.Fatalf("gw LB: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{}
		for _, p := range []*pool{cp, gp} {
			var bs []map[string]any
			healthy := 0
			for _, b := range p.backends {
				h := b.healthy.Load()
				if h {
					healthy++
				}
				bs = append(bs, map[string]any{
					"addr":    b.addr,
					"healthy": h,
					"conns":   b.conns.Load(),
					"fails":   b.fails.Load(),
				})
			}
			out[p.name] = map[string]any{
				"listen":   p.listenAddr,
				"healthy":  healthy,
				"total":    p.total.Load(),
				"retries":  p.retries.Load(),
				"failed":   p.failed.Load(),
				"backends": bs,
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	log.Printf("admin status on http://%s/status", *adminListen)
	log.Fatal(http.ListenAndServe(*adminListen, mux))
}
