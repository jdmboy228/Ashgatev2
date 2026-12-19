//go:build windows && e2e

package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ashgate/e2e/harness"
	"golang.org/x/net/dns/dnsmessage"
)

// This test process has no application rule. Only CONNECT through the
// fixture can reach these resolvers and present the expected certificate.
func encryptedDNS(t *testing.T, s *harness.Session) {
	name, err := dnsmessage.NewName(harness.RandHex(6) + ".example.com.")
	if err != nil {
		t.Fatal(err)
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 123, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	answer, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || !bytes.Equal(b, query) || r.URL.Path != "/dns-query" {
			http.Error(w, "bad query", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		if _, err := w.Write(answer); err != nil {
			t.Error(err)
		}
	}))
	defer doh.Close()
	dot, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: doh.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()
	const httpsAddr = "1.1.1.1:443"
	const tlsAddr = "8.8.8.8:853"
	s.Fx.HTTPRedirect.Store(httpsAddr, doh.Listener.Addr().String())
	defer s.Fx.HTTPRedirect.Delete(httpsAddr)
	s.Fx.HTTPRedirect.Store(tlsAddr, dot.Addr().String())
	defer s.Fx.HTTPRedirect.Delete(tlsAddr)
	roots := x509.NewCertPool()
	roots.AddCert(doh.Certificate())
	cfg := &tls.Config{RootCAs: roots, ServerName: "example.com"}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	resp, err := client.Post("https://"+httpsAddr+"/dns-query", "application/dns-message", bytes.NewReader(query))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || resp.StatusCode != 200 || !bytes.Equal(got, answer) {
		t.Fatalf("DoH response: %s %v", resp.Status, err)
	}

	frame := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
	go func() {
		c, err := dot.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
			return
		}
		b := make([]byte, len(query)+2)
		if _, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, frame(query)) {
			return
		}
		// The client below requires the complete framed reply.
		_, _ = c.Write(frame(answer))
	}()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", tlsAddr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(frame(query)); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len(answer)+2)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, frame(answer)) {
		t.Fatalf("invalid DoT response: %v", err)
	}
}
