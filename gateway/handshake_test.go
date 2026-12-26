package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

const series = `pqgate_handshakes_total{endpoint="svc:1",group="`

func TestHybridClientIsAccepted(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	for name, cfg := range map[string]*tls.Config{"hybrid only": hybrid(), "Go defaults": {}} {
		state, err := dial(g.addr, cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: got %s with %s", name, tls.VersionName(state.Version), state.CurveID)
		}
	}
	g.expectMetric(t, series+`X25519MLKEM768",result="accepted"} 2`)
}

func TestClassicalClientsAreRefusedAndCounted(t *testing.T) {
	// These switches turn the hybrid group off in Go's defaults. An explicit group list must not be affected.
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	g := startGateway(t, route{Upstream: upstream(t, ok)})

	tests := []struct {
		name   string
		cfg    *tls.Config
		group  string
		reason string
	}{
		{"X25519", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, "X25519", "no allowed key exchange"},
		{"P-256", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, "P-256", "no allowed key exchange"},
		{"P-521", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP521}}, "P-521", "no allowed key exchange"},
		{"other hybrid", &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}, "SecP256r1MLKEM768", "no allowed key exchange"},
		// The best group a TLS 1.2 client can use is classical, whatever else is in its list.
		{"TLS 1.2", &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384}}, "P-384", "does not support TLS 1.3"},
	}
	for _, tt := range tests {
		if state, err := dial(g.addr, tt.cfg); err == nil {
			t.Errorf("%s was accepted with %s", tt.name, state.CurveID)
		}
		g.expectMetric(t, series+tt.group+`",result="refused"} 1`)
		if !strings.Contains(g.logs.String(), tt.reason) {
			t.Errorf("%s: no log line with %q", tt.name, tt.reason)
		}
	}
	if _, err := dial(g.addr, &tls.Config{}); err == nil {
		t.Error("GODEBUG had no effect, so this test proves nothing: Go's defaults still offer the hybrid group")
	}
	if _, err := dial(g.addr, hybrid()); err != nil {
		t.Errorf("hybrid client refused with the hybrid group switched off in Go's defaults: %v", err)
	}
	g.expectMetric(t, series+`X25519MLKEM768",result="accepted"} 1`)
}

func TestAllowClassicalAcceptsBothAndPrefersHybrid(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok), AllowClassical: true})
	both := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
	for want, cfg := range map[tls.CurveID]*tls.Config{tls.X25519MLKEM768: both, tls.X25519: classical()} {
		if state, err := dial(g.addr, cfg); err != nil || state.CurveID != want {
			t.Errorf("want %s, got %s, %v", want, state.CurveID, err)
		}
	}
	if _, err := dial(g.addr, &tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
	g.expectMetric(t, series+`X25519",result="accepted"} 1`)
}

// A session ticket must not let a client skip the hybrid key exchange.
func TestResumptionStillNeedsTheHybridGroup(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	cache := tls.NewLRUClientSessionCache(4)
	get := func(cfg *tls.Config) (*http.Response, error) {
		cfg.ClientSessionCache, cfg.ServerName = cache, "gateway.test"
		resp, err := client(cfg, false).Get("https://" + g.addr)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return resp, err
	}
	if _, err := get(hybrid()); err != nil {
		t.Fatal(err)
	}
	resp, err := get(hybrid())
	if err != nil || !resp.TLS.DidResume || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected a resumed hybrid session, got %+v, %v", resp, err)
	}
	if _, err := get(classical()); err == nil {
		t.Error("a classical client got in with a session ticket")
	}
}

func TestClientThatRejectsTheCertificateIsNotCountedAsAccepted(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	if _, err := tls.Dial("tcp", g.addr, &tls.Config{}); err == nil {
		t.Fatal("a self-signed certificate was trusted")
	}
	g.expectMetric(t, series+`X25519MLKEM768",result="refused"} 1`)
	if !strings.Contains(g.logs.String(), "client ended the handshake") {
		t.Error("the log does not say why")
	}
}

func TestPlainHTTPAndPortChecks(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	resp, err := http.Get("http://" + g.addr)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("plain HTTP got %d", resp.StatusCode)
	}
	g.expectMetric(t, series+`none",result="refused"} 1`)

	conn, err := net.Dial("tcp", g.addr)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	g.expectMetric(t, series+`none",result="refused"} 1`) // connect and leave is not a handshake
}

func TestSilentClientsDoNotDelayOthers(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	for range 50 {
		conn, err := net.Dial("tcp", g.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	start := time.Now()
	if _, err := dial(g.addr, hybrid()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("handshake took %s", took)
	}
}

func TestRefusalLogIsLimited(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	for range 60 {
		dial(g.addr, classical())
	}
	g.expectMetric(t, series+`X25519",result="refused"} 60`)
	if n := strings.Count(g.logs.String(), "handshake refused"); n < 1 || n > refusalBurst+10 {
		t.Errorf("%d log lines for 60 refusals", n)
	}
	if strings.Contains(g.logs.String(), "TLS handshake error") {
		t.Error("http.Server's own handshake errors are logged too")
	}
}
