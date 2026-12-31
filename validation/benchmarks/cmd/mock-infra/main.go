package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	dnsCount  atomic.Uint64
	httpCount atomic.Uint64
)

func generateCerts(outDir string, ip net.IP) (tls.Certificate, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return tls.Certificate{}, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CellGlen-Soak24h-Mock-CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(outDir, "mock-ca.crt"), caPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "*.mock.test"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"*.mock.test", "mock.test"},
		IPAddresses:  []net.IP{ip},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	return tls.X509KeyPair(leafPEM, leafKeyPEM)
}

func buildDNSReply(req []byte, targetIP4 [4]byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(req)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	isMock := name == "mock.test" || strings.HasSuffix(name, ".mock.test")
	respHdr := dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	}
	if !isMock {
		respHdr.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, respHdr)
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if isMock && q.Type == dnsmessage.TypeA {
		ip := targetIP4
		if name == "rebind.mock.test" {
			ip = [4]byte{169, 254, 169, 254}
		} else if name == "loopback.mock.test" {
			ip = [4]byte{127, 0, 0, 1}
		}
		_ = b.AResource(dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   5,
		}, dnsmessage.AResource{A: ip})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func serveDNSUDP(conn *net.UDPConn, ip4 [4]byte) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		dnsCount.Add(1)
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func() {
			if reply := buildDNSReply(pkt, ip4); len(reply) > 0 {
				_, _ = conn.WriteToUDP(reply, addr)
			}
		}()
	}
}

func serveDNSTCP(ln net.Listener, ip4 [4]byte) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n < 12 || n > 4096 {
				return
			}
			pkt := make([]byte, n)
			if _, err := io.ReadFull(conn, pkt); err != nil {
				return
			}
			dnsCount.Add(1)
			if reply := buildDNSReply(pkt, ip4); len(reply) > 0 {
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply)))
				_, _ = conn.Write(lenBuf[:])
				_, _ = conn.Write(reply)
			}
		}(c)
	}
}

// The synthetic echo deliberately exercises the broker's response redactor.
func echoHeaders(w http.ResponseWriter, r *http.Request) {
	httpCount.Add(1)
	headers := make(map[string]string, len(r.Header))
	receipts := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		value := strings.Join(v, ", ")
		headers[k] = value
		receipts[strings.ToLower(k)] = fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"host": r.Host, "method": r.Method, "path": r.URL.Path,
		"headers": headers, "headerSHA256": receipts,
	})
}

// The fixture handles synthetic credentials only. A receipt proves all four
// decoded values agreed; the remaining lines exercise the wire-form redactor.
func echoSubstitution(w http.ResponseWriter, r *http.Request) {
	httpCount.Add(1)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	defer clear(raw)
	var body struct {
		Token string `json:"token"`
	}
	switch r.Header.Get("Content-Type") {
	case "application/json":
		err = json.Unmarshal(raw, &body)
	case "application/x-www-form-urlencoded":
		var form url.Values
		form, err = url.ParseQuery(string(raw))
		body.Token = form.Get("token")
	}
	token := r.Header.Get("X-CellGlen-Token")
	if err != nil || token == "" || token != body.Token || token != r.PathValue("token") || token != r.URL.Query().Get("token") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "%x\n%s\n%s\n%s\n%s\n", sha256.Sum256([]byte(token)), token, r.URL.EscapedPath(), r.URL.RawQuery, raw)
}

func main() {
	bindIP := flag.String("ip", "127.0.0.1", "IPv4 address to bind DNS(:53) and HTTPS(:443)")
	outDir := flag.String("out-dir", "/tmp/cellglen-bench-mock", "Output directory for mock-ca.crt")
	flag.Parse()

	ip := net.ParseIP(*bindIP).To4()
	if ip == nil {
		log.Fatalf("invalid IPv4: %s", *bindIP)
	}
	var ip4 [4]byte
	copy(ip4[:], ip)

	cert, err := generateCerts(*outDir, ip)
	if err != nil {
		log.Fatalf("cert gen failed: %v", err)
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		log.Fatalf("listen UDP :53 failed: %v", err)
	}
	defer udpConn.Close()
	go serveDNSUDP(udpConn, ip4)

	tcpDNS, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: 53})
	if err != nil {
		log.Fatalf("listen TCP :53 failed: %v", err)
	}
	defer tcpDNS.Close()
	go serveDNSTCP(tcpDNS, ip4)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		httpCount.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/echo", echoHeaders)
	mux.HandleFunc("POST /substitution/{token}", echoSubstitution)
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		httpCount.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		fl, _ := w.(http.Flusher)
		auth := r.Header.Get("Authorization")
		for i := range 8 {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			fmt.Fprintf(w, "data: {\"seq\":%d,\"host\":%q,\"hasAuth\":%v}\n\n", i, r.Host, auth != "")
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(200 * time.Millisecond)
		}
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, r *http.Request) {
		httpCount.Add(1)
		mb, _ := strconv.Atoi(r.URL.Query().Get("mb"))
		if mb < 1 {
			mb = 1
		}
		if mb > 32 {
			mb = 32
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = byte('A' + (i % 26))
		}
		for range mb * 16 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		httpCount.Add(1)
		http.Redirect(w, r, "https://evil.mock.test/steal", http.StatusFound)
	})

	srv := &http.Server{
		Addr:              net.JoinHostPort(*bindIP, "443"),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		},
	}
	tlsLn, err := tls.Listen("tcp4", srv.Addr, srv.TLSConfig)
	if err != nil {
		log.Fatalf("listen HTTPS :443 failed: %v", err)
	}
	defer tlsLn.Close()
	go func() {
		if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			log.Printf("https serve err: %v", err)
		}
	}()

	log.Printf("mock-infra ready on %s (DNS :53 UDP/TCP, HTTPS :443, CA=%s/mock-ca.crt)", *bindIP, *outDir)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	statTick := time.NewTicker(5 * time.Minute)
	defer statTick.Stop()
	for {
		select {
		case <-statTick.C:
			log.Printf("mock-infra stats dns=%d https=%d", dnsCount.Load(), httpCount.Load())
		case <-sigCh:
			log.Printf("mock-infra shutting down dns=%d https=%d", dnsCount.Load(), httpCount.Load())
			return
		}
	}
}
