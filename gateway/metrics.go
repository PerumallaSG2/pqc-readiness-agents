package main

import (
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	accepted = "accepted"
	refused  = "refused"
)

// metrics are plain counters in Prometheus text format. Every label value comes from the config or from a fixed list,
// except the status code, which is a number the upstream chose.
type metrics struct {
	mu             sync.Mutex
	handshakes     map[string]uint64
	requests       map[string]uint64
	upstreamErrors map[string]uint64
	info           map[string]uint64
}

func newMetrics(routes []route) *metrics {
	m := &metrics{
		handshakes:     map[string]uint64{},
		requests:       map[string]uint64{},
		upstreamErrors: map[string]uint64{},
		info:           map[string]uint64{},
	}
	for _, r := range routes {
		// Start at zero, so the first refusal shows up as an increase.
		m.handshakes[handshakeLabels(r.EndpointID, "X25519MLKEM768", accepted)] = 0
		m.handshakes[handshakeLabels(r.EndpointID, "X25519", refused)] = 0
		m.upstreamErrors[labels("endpoint", r.EndpointID)] = 0
		m.info[labels("endpoint", r.EndpointID, "listen", r.Listen, "allow_classical", strconv.FormatBool(r.AllowClassical))] = 1
	}
	return m
}

func (m *metrics) handshake(endpoint, group, result string) {
	m.add(m.handshakes, handshakeLabels(endpoint, group, result))
}

func (m *metrics) request(endpoint string, code int) {
	m.add(m.requests, labels("endpoint", endpoint, "code", strconv.Itoa(code)))
}

func (m *metrics) upstreamError(endpoint string) {
	m.add(m.upstreamErrors, labels("endpoint", endpoint))
}

func (m *metrics) add(counter map[string]uint64, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	counter[key]++
}

func (m *metrics) write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range []struct {
		name, kind, help string
		values           map[string]uint64
	}{
		{"pqgate_handshakes_total", "counter", "TLS handshakes by key exchange group. Accepted: the negotiated group. Refused: the best group the client offered.", m.handshakes},
		{"pqgate_requests_total", "counter", "HTTP requests by status code.", m.requests},
		{"pqgate_upstream_errors_total", "counter", "Requests the upstream did not answer.", m.upstreamErrors},
		{"pqgate_info", "gauge", "One series per route.", m.info},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.kind)
		for _, key := range slices.Sorted(maps.Keys(f.values)) {
			fmt.Fprintf(w, "%s{%s} %d\n", f.name, key, f.values[key])
		}
	}
}

func handshakeLabels(endpoint, group, result string) string {
	return labels("endpoint", endpoint, "group", group, "result", result)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func labels(pairs ...string) string {
	parts := make([]string, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		parts = append(parts, pairs[i]+`="`+labelEscaper.Replace(pairs[i+1])+`"`)
	}
	return strings.Join(parts, ",")
}

func newAdminServer(m *metrics, draining *atomic.Bool, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if draining.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.write(w)
	})
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(serverErrors{logger, "admin"}, "", 0),
	}
}
