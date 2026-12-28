// Command pqgate puts TLS 1.3 with a hybrid post-quantum key exchange (X25519MLKEM768) in front of HTTP
// services that cannot do it themselves.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const shutdownTimeout = 15 * time.Second

func main() {
	configPath := flag.String("config", "gateway.json", "path to the JSON config file")
	checkOnly := flag.Bool("check", false, "check the config and certificate, then exit")
	health := flag.Bool("healthcheck", false, "ask a running gateway with this config if it is healthy, then exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *health {
		if err := healthcheck(*configPath); err != nil {
			log.Error("not healthy", "error", err.Error())
			os.Exit(1)
		}
		return
	}
	if err := run(ctx, *configPath, *checkOnly, log); err != nil {
		log.Error("pqgate stopped", "error", err.Error())
		os.Exit(1)
	}
}

// healthcheck is for container images without a shell or curl.
func healthcheck(configPath string) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(cfg.AdminListen)
	if isWildcard(host) {
		host = "127.0.0.1"
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

func run(ctx context.Context, configPath string, checkOnly bool, log *slog.Logger) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return fmt.Errorf("config %s: %w", configPath, err)
	}
	certs, err := newCertStore(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return err
	}
	upstreams, err := newUpstreamClient(cfg.UpstreamTLS)
	if err != nil {
		return err
	}
	if checkOnly {
		log.Info("config is valid", "routes", len(cfg.Routes))
		return nil
	}

	stores := []*certStore{certs}
	if upstreams != nil && upstreams.certs != nil {
		stores = append(stores, upstreams.certs)
	}
	for _, s := range stores {
		go s.watch(ctx, certCheckInterval, log)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for range hup {
			for _, s := range stores {
				if err := s.reload(); err != nil {
					log.Error("certificate not reloaded, still using the old one", "file", s.certFile, "error", err.Error())
					continue
				}
				log.Info("certificate reloaded", "file", s.certFile)
			}
		}
	}()

	gw, err := newGateway(cfg, certs, upstreams, log)
	if err != nil {
		return err
	}
	return gw.serve(ctx)
}

// gateway is every listener of one process: one per route, plus the admin listener.
type gateway struct {
	log       *slog.Logger
	servers   []*http.Server
	listeners []net.Listener
	drain     time.Duration
	draining  *atomic.Bool
}

// newGateway opens every port before serving any, so a port conflict stops the start and nothing is half up.
func newGateway(cfg *config, certs *certStore, upstreams *upstreamClient, log *slog.Logger) (*gateway, error) {
	g := &gateway{log: log, drain: time.Duration(cfg.DrainSeconds) * time.Second, draining: &atomic.Bool{}}
	m := newMetrics(cfg.Routes)
	refusals := newRefusalLog(log)

	for _, r := range cfg.Routes {
		ln, err := net.Listen("tcp", r.Listen)
		if err != nil {
			g.close()
			return nil, fmt.Errorf("route %s: %w", r.EndpointID, err)
		}
		tlsConfig := serverTLSConfig(r.AllowClassical, certs.get)
		g.add(&handshakeListener{Listener: ln, config: tlsConfig, route: r, metrics: m, refusals: refusals},
			newRouteServer(r, tlsConfig, upstreams, g.draining, m, log))
		log.Info("route ready", "endpoint", r.EndpointID, "listen", ln.Addr().String(), "upstream", r.Upstream,
			"allow_classical", r.AllowClassical, "block_paths", r.BlockPaths)
	}

	ln, err := net.Listen("tcp", cfg.AdminListen)
	if err != nil {
		g.close()
		return nil, fmt.Errorf("admin listener: %w", err)
	}
	if !isLoopbackAddr(cfg.AdminListen) {
		log.Warn("the admin listener is not on loopback: anyone who can reach it can read the metrics",
			"admin_listen", cfg.AdminListen)
	}
	g.add(ln, newAdminServer(m, g.draining, log))
	return g, nil
}

func (g *gateway) add(ln net.Listener, srv *http.Server) {
	g.listeners = append(g.listeners, ln)
	g.servers = append(g.servers, srv)
}

func (g *gateway) close() {
	for _, ln := range g.listeners {
		ln.Close()
	}
}

// serve runs until ctx ends or one listener fails, then lets open requests finish.
func (g *gateway) serve(ctx context.Context) error {
	failed := make(chan error, len(g.servers))
	for i, srv := range g.servers {
		go func() { failed <- srv.Serve(g.listeners[i]) }()
	}
	var err error
	select {
	case <-ctx.Done():
		g.draining.Store(true) // /healthz answers 503 and clients are told to reconnect, but requests still work
		if g.drain > 0 {
			g.log.Info("draining", "seconds", g.drain.Seconds())
			select {
			case <-time.After(g.drain):
			case err = <-failed:
			}
		}
	case err = <-failed:
	}

	g.log.Info("shutting down")
	deadline, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range g.servers {
		wg.Go(func() {
			if srv.Shutdown(deadline) != nil {
				srv.Close()
			}
		})
	}
	wg.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// serverTLSConfig is the point of this program.
//
// Go picks a key exchange only from CurvePreferences (it ignores the order of the list and prefers post-quantum
// groups). With the hybrid group alone in the list, a client that does not offer it gets a handshake_failure alert.
// An explicit list also means GODEBUG=tlsmlkem=0 cannot switch the hybrid group off.
func serverTLSConfig(allowClassical bool, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768}
	if allowClassical {
		groups = append(groups, tls.X25519, tls.CurveP256)
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   groups,
		NextProtos:         []string{"h2", "http/1.1"},
		GetCertificate:     getCert,
		GetConfigForClient: recordOffer,
	}
}
