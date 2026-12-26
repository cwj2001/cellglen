package nodeagent

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
)

func TestTLSLiveDualCARotation(t *testing.T) {
	oldCA, newRoot := newCA(t), newCA(t)
	bridge := append(bytes.Clone(oldCA.pem), newRoot.pem...)
	serve := func(files TLSFiles) (*httptest.Server, func() error) {
		t.Helper()
		live, err := NewReloaderTLS(&files, "node")
		mustOK(t, err)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "controller" {
				http.Error(w, "unexpected peer", http.StatusForbidden)
				return
			}
			io.WriteString(w, r.Proto)
		}))
		srv.EnableHTTP2 = true
		srv.TLS, err = tlsMaterial(files, "node")
		mustOK(t, err)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv, live.ReloadTrustBundle
	}
	oldServer := oldCA.identity(t, "node")
	oldPeer, reloadOldPeer := serve(oldServer)
	newServer := newRoot.identity(t, "node")
	mustOK(t, os.WriteFile(newServer.CAFile, bridge, 0600))
	newPeer, _ := serve(newServer)
	wrongHost := newRoot.identity(t, "node", "not-localhost.example.invalid")
	mustOK(t, os.WriteFile(wrongHost.CAFile, bridge, 0600))
	wrongPeer, _ := serve(wrongHost)

	controller := oldCA.identity(t, "controller")
	live, err := NewReloaderTLS(&controller, "controller")
	mustOK(t, err)
	tr, err := ControllerTransport(controller, "controller", exactTLSRole("node"))
	mustOK(t, err)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	request := func(srv *httptest.Server) error {
		t.Helper()
		res, err := client.Get(srv.URL)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			return err
		}
		if res.StatusCode != http.StatusOK || string(body) != "HTTP/2.0" {
			t.Fatalf("request lost verified mTLS or HTTP/2 (%d, %q)", res.StatusCode, body)
		}
		return nil
	}
	untrusted := func(srv *httptest.Server) {
		t.Helper()
		var trustErr x509.UnknownAuthorityError
		if err := request(srv); !errors.As(err, &trustErr) {
			t.Fatalf("expected an unknown-authority error, got %v", err)
		}
	}
	mustOK(t, request(oldPeer))
	untrusted(newPeer)
	leaf, err := os.ReadFile(controller.CertFile)
	mustOK(t, err)
	for _, invalid := range [][]byte{nil, []byte("not PEM"), append(bytes.Clone(bridge), leaf...), append([]byte("junk\n"), bridge...)} {
		mustOK(t, os.WriteFile(controller.CAFile, invalid, 0600))
		if err := live.ReloadTrustBundle(); err == nil {
			t.Fatal("accepted invalid CA bundle")
		}
	}
	mustOK(t, request(oldPeer))
	untrusted(newPeer)

	mustOK(t, os.WriteFile(controller.CAFile, bridge, 0600))
	mustOK(t, live.ReloadTrustBundle())
	mustOK(t, request(oldPeer))
	mustOK(t, request(newPeer))
	var hostErr x509.HostnameError
	if err := request(wrongPeer); !errors.As(err, &hostErr) {
		t.Fatalf("IP SAN check did not reject peer: %v", err)
	}
	wrongRole, err := ControllerTransport(controller, "controller", exactTLSRole("gateway"))
	mustOK(t, err)
	defer wrongRole.CloseIdleConnections()
	if res, err := (&http.Client{Transport: wrongRole}).Get(newPeer.URL); !errors.Is(err, errTLSPeerRoleMismatch) {
		if res != nil {
			res.Body.Close()
		}
		t.Fatalf("trusted but wrong-role server was not rejected: %v", err)
	}

	next := newRoot.identity(t, "controller")
	mustOK(t, os.Rename(next.CertFile, controller.CertFile))
	mustOK(t, os.Rename(next.KeyFile, controller.KeyFile))
	mustOK(t, live.Reload())
	if err := request(oldPeer); err == nil {
		t.Fatal("server accepted a leaf under a CA not yet trusted")
	}
	mustOK(t, os.WriteFile(oldServer.CAFile, bridge, 0600))
	mustOK(t, reloadOldPeer())
	mustOK(t, request(oldPeer))
	upgrade := newUpgradeTransport(controller, tr)
	defer upgrade.CloseIdleConnections()
	h1 := &http.Client{Transport: upgrade}
	res, err := h1.Get(oldPeer.URL)
	mustOK(t, err)
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	mustOK(t, err)
	if res.StatusCode != http.StatusOK || string(body) != "HTTP/1.1" {
		t.Fatalf("upgrade transport lost its HTTP/1.1 ALPN: %d, %q", res.StatusCode, body)
	}

	mustOK(t, os.WriteFile(controller.CAFile, newRoot.pem, 0600))
	mustOK(t, live.ReloadTrustBundle())
	untrusted(oldPeer) // The idle HTTP/2 connection must not survive trust removal.
	var trustErr x509.UnknownAuthorityError
	if res, err := h1.Get(oldPeer.URL); !errors.As(err, &trustErr) {
		if res != nil {
			res.Body.Close()
		}
		t.Fatalf("upgrade connection survived trust removal: %v", err)
	}
	mustOK(t, request(newPeer))
}

func TestReloaderTLSRequiresBothConfiguredRoles(t *testing.T) {
	ca := newCA(t)
	files := ca.identity(t, "combined", "localhost", "journal.example.invalid")
	serverRole := exactTLSRole("combined")
	journalRole := func(cert *x509.Certificate) bool { return slices.Contains(cert.DNSNames, "journal.example.invalid") }
	live, err := NewReloaderTLSWithRoles(&files, "controller-config-role", serverRole, journalRole)
	mustOK(t, err)
	if _, err := ControllerTransport(files, "controller-config-role", exactTLSRole("node")); err != nil {
		t.Fatal(err)
	}
	next := ca.identity(t, "combined", "localhost")
	mustOK(t, os.Rename(next.CertFile, files.CertFile))
	mustOK(t, os.Rename(next.KeyFile, files.KeyFile))
	if err := live.Reload(); err == nil {
		t.Fatal("accepted certificate missing the journal role")
	}
	current, err := live.GetCertificate(nil)
	mustOK(t, err)
	if !journalRole(current.Leaf) {
		t.Fatal("failed reload displaced working dual-role certificate")
	}
}
