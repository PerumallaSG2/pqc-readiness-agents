package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"time"
)

const (
	readHeaderTimeout = 10 * time.Second // also the limit for the TLS handshake
	readTimeout       = 60 * time.Second
	writeTimeout      = 120 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 64 << 10

	statusClientClosed = 499 // nginx's code for "the client left before the answer"
)

func newRouteServer(r route, tlsConfig *tls.Config, upstreams *upstreamClient, draining *atomic.Bool, m *metrics,
	logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           newRouteHandler(r, upstreams, draining, m, logger),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(serverErrors{logger, r.EndpointID}, "", 0),
	}
}

func newRouteHandler(r route, upstreams *upstreamClient, draining *atomic.Bool, m *metrics, logger *slog.Logger) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(r.upstreamURL)
			pr.Out.Host = pr.In.Host // so links the service builds point at the gateway, not at loopback
			dropForwardingHeaders(pr.Out.Header)
			pr.SetXForwarded()
			// Any other upgrade (h2c above all) would open a tunnel that skips the path rules.
			if u := pr.Out.Header.Get("Upgrade"); u != "" && !strings.EqualFold(u, "websocket") {
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
		},
		Transport: newTransport(r, upstreams),
		ErrorLog:  log.New(io.Discard, "", 0), // ErrorHandler reports what matters
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if errors.Is(req.Context().Err(), context.Canceled) {
				w.WriteHeader(statusClientClosed) // for the metrics only; the upstream did nothing wrong
				return
			}
			m.upstreamError(r.EndpointID)
			logger.Warn("upstream error", "endpoint", r.EndpointID, "error", err.Error())
			status := http.StatusBadGateway
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				status = http.StatusGatewayTimeout
			}
			http.Error(w, http.StatusText(status), status)
		},
	}
	blocked := newPathBlocker(r.BlockPaths)

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		defer func() { m.request(r.EndpointID, rec.code) }()
		if draining.Load() {
			w.Header().Set("Connection", "close") // the client's next request goes to another gateway; HTTP/2 gets a GOAWAY
		}
		switch {
		case req.Method == http.MethodConnect:
			http.Error(rec, "CONNECT is not supported", http.StatusMethodNotAllowed)
		case blocked.blocks(req.URL):
			http.NotFound(rec, req)
		default:
			proxy.ServeHTTP(rec, req)
		}
	})
}

func newTransport(r route, upstreams *upstreamClient) *http.Transport {
	t := &http.Transport{
		Proxy:                 nil, // never send upstream traffic through HTTP_PROXY
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
		DisableCompression:    true, // pass bodies through unchanged
	}
	if r.upstreamURL.Scheme != "https" {
		return t
	}
	if upstreams != nil {
		t.TLSClientConfig = upstreams.tlsConfig()
	} else if isLoopbackHost(r.upstreamURL.Hostname()) {
		// The service's certificate names its public host, not 127.0.0.1. This hop never leaves the machine, where
		// plain HTTP is accepted as well. An https upstream on another machine is always verified.
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return t
}

// dropForwardingHeaders removes what a client could use to fake its address, host or scheme. ReverseProxy only knows
// the common four; Spring also reads X-Forwarded-Port, -Prefix and -Ssl.
func dropForwardingHeaders(h http.Header) {
	for name := range h {
		n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if n == "forwarded" || n == "x-real-ip" || strings.HasPrefix(n, "x-forwarded") {
			delete(h, name)
		}
	}
}

// statusRecorder remembers the final status code. Unwrap keeps streaming working.
type statusRecorder struct {
	http.ResponseWriter
	code  int
	wrote bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wrote && code >= 200 {
		s.code, s.wrote = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.wrote = true
	return s.ResponseWriter.Write(b)
}

// Hijack is only used after the upstream agreed to a protocol switch. ReverseProxy then writes the 101 itself.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	s.code, s.wrote = http.StatusSwitchingProtocols, true
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// serverErrors turns http.Server's own log lines into JSON. Handshake errors are left out: refusalLog has them.
type serverErrors struct {
	log      *slog.Logger
	endpoint string
}

func (s serverErrors) Write(b []byte) (int, error) {
	if line := strings.TrimSpace(string(b)); !strings.HasPrefix(line, "http: TLS handshake error") {
		s.log.Warn("server error", "endpoint", s.endpoint, "error", line)
	}
	return len(b), nil
}
