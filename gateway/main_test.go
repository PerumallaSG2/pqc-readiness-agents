package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a log target that the race detector is happy with.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testGateway struct {
	addr, admin string
	logs        *syncBuffer
	certs       *certStore
	stop        func() error
}

func writeCert(t *testing.T, dir, name string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func startGateway(t *testing.T, r route) *testGateway { return startGatewayWith(t, r, config{}) }

// startGatewayWith takes the drain time and the upstream TLS settings from cfg.
func startGatewayWith(t *testing.T, r route, extra config) *testGateway {
	t.Helper()
	certFile, keyFile := writeCert(t, t.TempDir(), "first")
	certs, err := newCertStore(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	r.EndpointID, r.Listen = "svc:1", freeAddr(t)
	cfg := &config{CertFile: certFile, KeyFile: keyFile, AdminListen: freeAddr(t), Routes: []route{r},
		UpstreamTLS: extra.UpstreamTLS, DrainSeconds: extra.DrainSeconds}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	upstreams, err := newUpstreamClient(cfg.UpstreamTLS)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	gw, err := newGateway(cfg, certs, upstreams, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gw.serve(ctx) }()
	stop := sync.OnceValue(func() error { cancel(); return <-done })
	t.Cleanup(func() { stop() })
	return &testGateway{addr: r.Listen, admin: cfg.AdminListen, logs: logs, certs: certs, stop: stop}
}

func upstream(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func ok(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") }

func dial(addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	cfg.InsecureSkipVerify = true
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

func client(cfg *tls.Config, h2 bool) *http.Client {
	cfg.InsecureSkipVerify = true
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: h2, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func hybrid() *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }

func classical() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}}
}

func (g *testGateway) metrics(t *testing.T) string {
	t.Helper()
	resp, err := http.Get("http://" + g.admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// expectMetric waits a little: the server may still be finishing after the client has its answer.
func (g *testGateway) expectMetric(t *testing.T, line string) {
	t.Helper()
	var got string
	for range 100 {
		if got = g.metrics(t); strings.Contains(got, line+"\n") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("missing %q in\n%s", line, got)
}
