package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tlsUpstream is a service with its own certificate that asks for a client certificate signed by clientCA.
func tlsUpstream(t *testing.T, clientCA string, groups ...tls.CurveID) (url, caFile string) {
	t.Helper()
	certFile, keyFile := writeCert(t, t.TempDir(), "service")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(clientCA)
	pool.AppendCertsFromPEM(pem)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, groupLabel(r.TLS.CurveID)+" "+r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		CurvePreferences: groups}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, certFile
}

func TestUpstreamWithPrivateCA(t *testing.T) {
	clientCert, clientKey := writeCert(t, t.TempDir(), "gateway")
	otherCA, _ := writeCert(t, t.TempDir(), "other")
	hybridURL, hybridCA := tlsUpstream(t, clientCert, tls.X25519MLKEM768, tls.X25519)
	classicalURL, classicalCA := tlsUpstream(t, clientCert, tls.X25519, tls.CurveP256)

	for name, c := range map[string]struct {
		url    string
		tls    upstreamTLS
		status int
		body   string
	}{
		"hybrid with client certificate": {hybridURL, upstreamTLS{hybridCA, clientCert, clientKey}, 200, "X25519MLKEM768 gateway"},
		"no client certificate":          {hybridURL, upstreamTLS{CAFile: hybridCA}, 502, ""},
		"service signed by another CA":   {hybridURL, upstreamTLS{otherCA, clientCert, clientKey}, 502, ""},
		"service without hybrid":         {classicalURL, upstreamTLS{classicalCA, clientCert, clientKey}, 502, ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := startGatewayWith(t, route{Upstream: c.url}, config{UpstreamTLS: &c.tls})
			resp, err := client(hybrid(), true).Get("https://" + g.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status || c.body != "" && string(body) != c.body {
				t.Errorf("got %d %q", resp.StatusCode, body)
			}
		})
	}
}

func TestRenewedCertificateIsPickedUp(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeCert(t, dir, "first")
	s, err := newCertStore(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.reloadIfChanged(); changed || err != nil {
		t.Errorf("nothing changed, but got %v %v", changed, err)
	}
	goodKey, _ := os.ReadFile(keyFile)
	os.WriteFile(keyFile, []byte("half written"), 0o600)
	if changed, err := s.reloadIfChanged(); changed || err == nil {
		t.Errorf("a broken pair: got %v %v", changed, err)
	}
	if changed, err := s.reloadIfChanged(); changed || err != nil {
		t.Errorf("a broken pair must be reported once: got %v %v", changed, err)
	}
	os.WriteFile(keyFile, goodKey, 0o600)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logs := &syncBuffer{}
	go s.watch(ctx, 10*time.Millisecond, slog.New(slog.NewJSONHandler(logs, nil)))
	writeCert(t, dir, "second")
	for range 200 {
		if s.current.Load().Leaf.Subject.CommonName == "second" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("the renewed certificate is not in use: %s", logs)
}

func TestDrainKeepsServingWhileUnhealthy(t *testing.T) {
	g := startGatewayWith(t, route{Upstream: upstream(t, ok)}, config{DrainSeconds: 2})
	configFile := filepath.Join(t.TempDir(), "gateway.json")
	os.WriteFile(configFile, []byte(`{"cert_file":"c","key_file":"k","admin_listen":"`+g.admin+
		`","routes":[{"endpoint_id":"a","listen":"127.0.0.1:1","upstream":"http://127.0.0.1:2"}]}`), 0o600)
	if err := healthcheck(configFile); err != nil {
		t.Fatal(err)
	}

	stopped := make(chan error, 1)
	go func() { stopped <- g.stop() }()
	var err error
	for range 100 {
		if err = healthcheck(configFile); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("health while draining: %v", err)
	}
	c := client(hybrid(), false)
	c.Transport.(*http.Transport).DisableKeepAlives = false
	resp, err := c.Get("https://" + g.addr)
	if err != nil {
		t.Fatalf("a request while draining failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !resp.Close {
		t.Errorf("got %d, close=%v", resp.StatusCode, resp.Close)
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
	if healthcheck(configFile) == nil {
		t.Error("healthy after stopping")
	}
}
