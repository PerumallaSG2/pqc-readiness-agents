package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const certCheckInterval = 10 * time.Second

// certStore holds the current certificate, so it can be swapped without dropping connections: on SIGHUP, or when watch
// sees that the files changed.
type certStore struct {
	certFile, keyFile string
	current           atomic.Pointer[tls.Certificate]

	mu   sync.Mutex
	seen []byte // the file contents of the last attempt, good or bad
}

func newCertStore(certFile, keyFile string) (*certStore, error) {
	s := &certStore{certFile: certFile, keyFile: keyFile}
	return s, s.reload()
}

func (s *certStore) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	certPEM, keyPEM, err := s.read()
	if err != nil {
		return err
	}
	return s.use(certPEM, keyPEM)
}

// reloadIfChanged tells whether a new certificate is in use. A pair that can't be used is reported once, then again only
// when the files change: a renewal writes two files, so a half-written pair is normal for a moment.
func (s *certStore) reloadIfChanged() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	certPEM, keyPEM, err := s.read()
	if err != nil {
		return false, err
	}
	if bytes.Equal(s.seen, join(certPEM, keyPEM)) {
		return false, nil
	}
	if err := s.use(certPEM, keyPEM); err != nil {
		return false, err
	}
	return true, nil
}

func (s *certStore) read() (certPEM, keyPEM []byte, err error) {
	if certPEM, err = os.ReadFile(s.certFile); err == nil {
		keyPEM, err = os.ReadFile(s.keyFile)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load certificate: %w", err)
	}
	return certPEM, keyPEM, nil
}

func (s *certStore) use(certPEM, keyPEM []byte) error {
	s.seen = join(certPEM, keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}
	s.current.Store(&cert)
	return nil
}

func join(a, b []byte) []byte { return bytes.Join([][]byte{a, b}, []byte{0}) }

func (s *certStore) watch(ctx context.Context, every time.Duration, log *slog.Logger) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			switch changed, err := s.reloadIfChanged(); {
			case err != nil:
				log.Error("renewed certificate not usable, still using the old one", "file", s.certFile, "error", err.Error())
			case changed:
				log.Info("certificate reloaded", "file", s.certFile, "not_after", s.current.Load().Leaf.NotAfter)
			}
		}
	}
}

func (s *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.current.Load(), nil
}

// upstreamClient is how the gateway talks to https services with a private CA: hybrid key exchange only, and the
// service's certificate is always checked. certs is nil without mutual TLS.
type upstreamClient struct {
	roots *x509.CertPool
	certs *certStore
}

func newUpstreamClient(c *upstreamTLS) (*upstreamClient, error) {
	if c == nil {
		return nil, nil
	}
	pem, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("upstream_tls: %w", err)
	}
	u := &upstreamClient{roots: x509.NewCertPool()}
	if !u.roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("upstream_tls: no certificate in " + c.CAFile)
	}
	if c.CertFile != "" {
		if u.certs, err = newCertStore(c.CertFile, c.KeyFile); err != nil {
			return nil, fmt.Errorf("upstream_tls: %w", err)
		}
	}
	return u, nil
}

func (u *upstreamClient) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		RootCAs:          u.roots,
	}
	if u.certs != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return u.certs.current.Load(), nil
		}
	}
	return cfg
}
