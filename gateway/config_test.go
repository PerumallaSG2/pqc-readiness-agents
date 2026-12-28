package main

import (
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func parse(routes, extra string) error {
	_, err := parseConfig(strings.NewReader(`{"cert_file":"c","key_file":"k"` + extra + `,"routes":[` + routes + `]}`))
	return err
}

func TestConfigIsChecked(t *testing.T) {
	good := `{"endpoint_id":"a","listen":"0.0.0.0:8443","upstream":"http://127.0.0.1:8081"}`
	route := func(field, value string) string {
		return strings.TrimSuffix(good, "}") + `,"` + field + `":` + value + `}`
	}
	valid := []string{
		good,
		route("upstream", `"http://localhost:8081/"`),
		route("upstream", `"http://[::1]:8081"`),
		route("upstream", `"https://service.example.com"`),
		route("block_paths", `["/internal/", "/admin"]`),
		route("upstream", `"http://10.0.0.5:80","allow_remote_plaintext_upstream":true`),
		route("listen", `"192.0.2.1:8081"`), // same port as the service, but on the public address
		good + `,{"endpoint_id":"b","listen":":8444","upstream":"http://127.0.0.1:8082"}`,
	}
	for _, r := range valid {
		if err := parse(r, ""); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	invalid := map[string]string{
		"":                                     "at least one route",
		route("typo", "true"):                  "unknown field",
		route("upstream", `"ftp://127.0.0.1"`): "http://",
		route("upstream", `"http://10.0.0.5:8081"`):            "unencrypted",
		route("upstream", `"http://payment-api:8081"`):         "unencrypted",
		route("upstream", `"http://127.0.0.1.example.com:80"`): "unencrypted",
		route("upstream", `"http://127.0.0.1:8081/base"`):      "only scheme, host and port",
		route("upstream", `"http://u:p@127.0.0.1:8081"`):       "only scheme, host and port",
		route("upstream", `"http://127.0.0.1:8443"`):           "points back",
		route("listen", `"8443"`):                              "host:port",
		route("listen", `"0.0.0.0:0"`):                         "bad port",
		route("listen", `"0.0.0.0:99999"`):                     "bad port",
		route("listen", `"0.0.0.0:9464"`):                      "already used by admin_listen",
		route("block_paths", `["internal"]`):                   "plain path",
		route("block_paths", `["/"]`):                          "plain path",
		route("block_paths", `["/a/../b"]`):                    "plain path",
		route("endpoint_id", `""`):                             "endpoint_id is required",
		good + "," + good:                                      "used twice",
		good + "," + strings.Replace(good, `"a"`, `"b"`, 1):    "already used by a",
		good + `],"routes":[`:                                  "at least one route",
	}
	for r, want := range invalid {
		if err := parse(r, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", r, want, err)
		}
	}
	for extra, want := range map[string]string{
		`,"admin_listen":"nope"`:                          "admin_listen",
		`,"drain_seconds":-1`:                             "drain_seconds",
		`,"upstream_tls":{}`:                              "ca_file is required",
		`,"upstream_tls":{"ca_file":"a","cert_file":"b"}`: "belong together",
	} {
		if err := parse(good, extra); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", extra, want, err)
		}
	}
	if err := parse(good, `,"drain_seconds":5,"upstream_tls":{"ca_file":"a","cert_file":"b","key_file":"c"}`); err != nil {
		t.Error(err)
	}
	if _, err := parseConfig(strings.NewReader(`{"cert_file":"c","key_file":"k","routes":[` + good + `]} {}`)); err == nil {
		t.Error("trailing data was accepted")
	}
}

func TestLoadConfigResolvesFilesNextToTheConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.json")
	os.WriteFile(path, []byte(`{"cert_file":"dev.pem","key_file":"/abs/key.pem",
		"routes":[{"endpoint_id":"a","listen":"0.0.0.0:8443","upstream":"http://127.0.0.1:8081"}]}`), 0o600)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertFile != filepath.Join(dir, "dev.pem") || cfg.KeyFile != "/abs/key.pem" || cfg.AdminListen != defaultAdminListen {
		t.Errorf("got %+v", cfg)
	}
}

func TestCertificateReload(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	name := func() string {
		state, err := dial(g.addr, hybrid())
		if err != nil {
			t.Fatal(err)
		}
		return state.PeerCertificates[0].Subject.CommonName
	}
	if got := name(); got != "first" {
		t.Fatalf("got %q", got)
	}
	writeCert(t, filepath.Dir(g.certs.certFile), "second")
	if err := g.certs.reload(); err != nil {
		t.Fatal(err)
	}
	if got := name(); got != "second" {
		t.Errorf("after reload: %q", got)
	}
	os.WriteFile(g.certs.certFile, []byte("broken"), 0o600)
	if err := g.certs.reload(); err == nil {
		t.Error("a broken certificate was accepted")
	}
	if got := name(); got != "second" {
		t.Errorf("after a failed reload: %q", got)
	}
	if _, err := x509.ParseCertificate(g.certs.current.Load().Certificate[0]); err != nil {
		t.Error(err)
	}
}

func TestAdminEndpoints(t *testing.T) {
	g := startGateway(t, route{Upstream: upstream(t, ok)})
	g.expectMetric(t, `pqgate_info{endpoint="svc:1",listen="`+g.addr+`",allow_classical="false"} 1`)
	for path, want := range map[string]int{"/healthz": 200, "/metrics": 200, "/debug/pprof/": 404} {
		resp, err := http.Get("http://" + g.admin + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: got %d", path, resp.StatusCode)
		}
	}
	if got := labels("a", "x\"\\\ny"); got != `a="x\"\\\ny"` {
		t.Errorf("labels are not escaped: %s", got)
	}
}
