package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestForwardingHeadersComeFromTheGateway(t *testing.T) {
	var got http.Header
	var host string
	g := startGateway(t, route{Upstream: upstream(t, func(w http.ResponseWriter, r *http.Request) {
		got, host = r.Header.Clone(), r.Host
		io.Copy(w, r.Body)
	})})
	for _, h2 := range []bool{false, true} {
		req, _ := http.NewRequest("POST", "https://"+g.addr+"/payments?a=1", strings.NewReader("body"))
		for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
			"X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Ssl", "X_Forwarded_For", "X-Real-Ip"} {
			req.Header[h] = []string{"6.6.6.6"}
		}
		req.Header.Set("Idempotency-Key", "k1")
		req.Host = "pay.example.com"
		resp, err := client(hybrid(), h2).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if (resp.ProtoMajor == 2) != h2 || string(body) != "body" {
			t.Errorf("h2=%v: got HTTP/%d, body %q", h2, resp.ProtoMajor, body)
		}
		for name, values := range got {
			if strings.Contains(strings.Join(values, ","), "6.6.6.6") {
				t.Errorf("client-supplied %s reached the service", name)
			}
		}
		want := map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https",
			"X-Forwarded-Host": "pay.example.com", "Idempotency-Key": "k1"}
		for name, value := range want {
			if got.Get(name) != value {
				t.Errorf("%s = %q, want %q", name, got.Get(name), value)
			}
		}
		if host != "pay.example.com" {
			t.Errorf("Host = %q", host)
		}
	}
	g.expectMetric(t, `pqgate_requests_total{endpoint="svc:1",code="200"} 2`)
}

func TestBlockedPaths(t *testing.T) {
	reached := make(chan string, 1)
	g := startGateway(t, route{BlockPaths: []string{"/internal/"}, Upstream: upstream(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- r.RequestURI
	})})
	blocked := []string{
		"/internal", "/internal/", "/internal/reconciliation/payments?limit=1", "/INTERNAL/x", "/Internal",
		"//internal/x", "///internal", "/./internal/x", "/x/../internal/x", "/x/y/../../internal",
		"/%69nternal/x", "/inter%6eal/x", "/%2569nternal/x", "/%252569nternal/x",
		"/%2finternal/x", "/x%2f..%2finternal/x", "/x/%2e%2e/internal/x", "/x/%2E%2E%2Finternal",
		"/a%2Fb/%2e%2e/internal/x", // blocked for servers that keep %2F as an ordinary character
		"/internal;v=1/x", "/x/..;/internal/x", "/;/internal/x", "/internal%3bv=1/x", "/x;a/..;b/internal",
		"/internal%2Fx", "/internal%5cx", "/x/..%5cinternal/x", "/internal//x", "/internal/./x", "/internal/../internal/x",
	}
	for _, p := range blocked {
		if code := rawGet(t, g.addr, p); code != 404 && code != 400 {
			t.Errorf("%s: got %d", p, code)
		}
		select {
		case uri := <-reached:
			t.Errorf("%s reached the service as %s", p, uri)
		default:
		}
	}
	allowed := []string{"/", "/payments", "/payments/internal-1", "/internals", "/internal.txt", "/payments?next=/internal/x",
		"/payments/internal/1", "/a%20b", "/sale-50%25", "/v;x=1/payments", "/internal/../payments"}
	for _, p := range allowed {
		code := rawGet(t, g.addr, p)
		if p == "/internal/../payments" { // harmless when resolved, but refused because it uses a trick next to a blocked name
			if code != 404 {
				t.Errorf("%s: got %d", p, code)
			}
			continue
		}
		if code != 200 {
			t.Errorf("%s: got %d", p, code)
			continue
		}
		if uri := <-reached; uri != p {
			t.Errorf("%s was changed to %s", p, uri)
		}
	}
}

// rawGet sends the path exactly as written; http.Client would tidy it up first.
func rawGet(t *testing.T, addr, path string) int {
	t.Helper()
	resp := rawRequest(t, addr, "GET "+path+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	return resp.StatusCode
}

func rawRequest(t *testing.T, addr, request string) *http.Response {
	t.Helper()
	cfg := hybrid()
	cfg.InsecureSkipVerify = true
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, request)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%q: %v", request, err)
	}
	return resp
}

func TestAbsoluteFormAndConnectDoNotBypassBlocking(t *testing.T) {
	g := startGateway(t, route{BlockPaths: []string{"/internal/"}, Upstream: upstream(t, ok)})
	if code := rawGet(t, g.addr, "http://other/internal/x"); code != 404 {
		t.Errorf("absolute form: got %d", code)
	}
	if resp := rawRequest(t, g.addr, "CONNECT other:443 HTTP/1.1\r\nHost: other:443\r\n\r\n"); resp.StatusCode != 405 {
		t.Errorf("CONNECT: got %d", resp.StatusCode)
	}
}

// After an h2c upgrade the gateway would only copy bytes, and blocked paths could be requested inside the tunnel.
func TestOnlyWebSocketUpgradesReachTheService(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, func(w http.ResponseWriter, r *http.Request) {
		protocol := r.Header.Get("Upgrade")
		if protocol == "" {
			io.WriteString(w, "no upgrade seen")
			return
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", protocol)
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		line, _ := rw.ReadString('\n')
		fmt.Fprintf(rw, "echo %s", line)
		rw.Flush()
	})})
	request := "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAA\r\nUpgrade: %s\r\n\r\n%s"
	if resp := rawRequest(t, g.addr, fmt.Sprintf(request, "h2c", "")); resp.StatusCode != 200 {
		t.Errorf("h2c: got %d", resp.StatusCode)
	}
	t.Run("websocket", func(t *testing.T) { // a subtest, so the connection is closed before the count is checked
		if resp := rawRequest(t, g.addr, fmt.Sprintf(request, "websocket", "hi\n")); resp.StatusCode != 101 {
			t.Errorf("got %d", resp.StatusCode)
		}
	})
	g.expectMetric(t, `pqgate_requests_total{endpoint="svc:1",code="101"} 1`)
}

func TestUpstreamDown(t *testing.T) {
	g := startGateway(t, route{Upstream: "http://" + freeAddr(t)})
	resp, err := client(hybrid(), true).Get("https://" + g.addr + "/secret-path?token=abc")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("got %d", resp.StatusCode)
	}
	g.expectMetric(t, `pqgate_upstream_errors_total{endpoint="svc:1"} 1`)
	g.expectMetric(t, `pqgate_requests_total{endpoint="svc:1",code="502"} 1`)
	if logs := g.logs.String(); strings.Contains(logs, "secret-path") || strings.Contains(logs, "token") {
		t.Errorf("the request leaked into the log: %s", logs)
	}
}

func TestLoopbackHTTPSUpstream(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	t.Cleanup(srv.Close)
	g := startGateway(t, route{Upstream: srv.URL})
	resp, err := client(hybrid(), true).Get("https://" + g.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); string(body) != "hello" {
		t.Errorf("got %d %q", resp.StatusCode, body)
	}
}

func TestShutdownLetsAnOpenRequestFinish(t *testing.T) {
	started := make(chan struct{})
	g := startGateway(t, route{Upstream: upstream(t, func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		io.WriteString(w, "done")
	})})
	result := make(chan string, 1)
	go func() {
		resp, err := client(hybrid(), false).Get("https://" + g.addr)
		if err != nil {
			result <- err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		result <- string(body)
	}()
	<-started
	if err := g.stop(); err != nil {
		t.Error(err)
	}
	if got := <-result; got != "done" {
		t.Errorf("open request ended with %q", got)
	}
	if _, err := dial(g.addr, hybrid()); err == nil {
		t.Error("still accepting connections")
	}
}
