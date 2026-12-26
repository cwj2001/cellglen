// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

var (
	errDestination  = errors.New("registry destination not permitted")
	registryPrivate = egress.ProtectedPrefixes()
	registryNever   = append(egress.InvalidPrefixes(),
		netip.MustParsePrefix("169.254.169.254/32"),
		netip.MustParsePrefix("169.254.170.2/32"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
		netip.MustParsePrefix("10.200.0.0/16"),
		netip.MustParsePrefix("172.30.0.0/30"),
	)
)

type registryDialer struct {
	allowPrivate bool
	allowed      []netip.Prefix
	lookup       func(context.Context, string, string) ([]netip.Addr, error)
	dial         func(context.Context, string, string) (net.Conn, error)
}

func (d *registryDialer) permits(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, p := range registryNever {
		if p.Contains(ip) {
			return false
		}
	}
	for _, p := range registryPrivate {
		if !p.Contains(ip) {
			continue
		}
		if len(d.allowed) == 0 {
			return d.allowPrivate
		}
		for _, grant := range d.allowed {
			if grant.Contains(ip) {
				return true
			}
		}
		return false
	}
	return true
}

// Resolve once per connection, reject the whole answer set on any forbidden
// IP, and pass only checked literals to the socket dialer. The HTTP transport
// still verifies TLS against the original hostname, not the chosen IP.
func (d *registryDialer) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errDestination
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = d.lookup(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("registry DNS lookup failed")
		}
	}
	for _, ip := range ips {
		if !d.permits(ip) {
			return nil, errDestination
		}
	}
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := d.dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("registry connection failed")
}

func registryRoots(path string) (*x509.CertPool, error) {
	// ConfigMap volumes use symlinks. Validate the opened descriptor rather
	// than refusing the symlink, and never block on an unexpected FIFO.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errors.New("cannot open registry CA file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("registry CA file must be regular")
	}
	pem, err := readBounded(f, maxMetadataBytes)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid registry CA file")
	}
	return pool, nil
}

func (c *Client) configureHTTP(opts Options) error {
	for _, p := range opts.AllowedCIDRs {
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() {
			return errors.New("invalid registry network grant")
		}
	}
	// PreferGo preserves native A records as IPv4 instead of projecting
	// them to the same 16-byte representation as mapped AAAA records.
	d := &registryDialer{
		allowPrivate: opts.AllowPrivateNetworks, allowed: slices.Clone(opts.AllowedCIDRs),
		lookup: (&net.Resolver{PreferGo: true, StrictErrors: true}).LookupNetIP,
		dial:   (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
	}
	newHTTP := func(roots *x509.CertPool) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				Proxy: nil, DisableCompression: true, DialContext: d.dialContext,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
				MaxResponseHeaderBytes: 128 << 10, IdleConnTimeout: 90 * time.Second,
			},
			Timeout:       15 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	c.http = newHTTP(nil)
	if opts.CAFile == "" {
		if len(opts.CAHosts) != 0 {
			return errors.New("registry CA hosts require a CA file")
		}
		return nil
	}
	roots, err := registryRoots(opts.CAFile)
	if err != nil {
		return err
	}
	c.caHosts = make(map[string]bool, len(opts.CAHosts))
	for _, raw := range opts.CAHosts {
		host, err := canonicalAuthority(raw)
		if err != nil {
			return errors.New("invalid registry CA host")
		}
		c.caHosts[host] = true
	}
	c.privateHTTP = newHTTP(roots)
	return nil
}

// Distinct connection pools prevent a connection authenticated under one
// trust policy from being reused by a request under another.
func (s *session) httpFor(target string) (*http.Client, error) {
	c := s.client
	if c.privateHTTP == nil {
		return c.http, nil
	}
	if len(c.caHosts) == 0 && target == s.host {
		return c.privateHTTP, nil
	}
	if c.caHosts[target] {
		if !c.caHosts[s.host] {
			return nil, errDestination
		}
		return c.privateHTTP, nil
	}
	return c.http, nil
}

// CloseIdleConnections releases unused sockets in both trust domains without
// interrupting active downloads.
func (c *Client) CloseIdleConnections() {
	c.http.CloseIdleConnections()
	if c.privateHTTP != nil {
		c.privateHTTP.CloseIdleConnections()
	}
}

// Close implements io.Closer for a build-scoped client.
func (c *Client) Close() error {
	c.CloseIdleConnections()
	return nil
}
