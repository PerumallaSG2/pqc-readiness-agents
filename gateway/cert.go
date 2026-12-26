package main

import (
	"crypto/tls"
	"fmt"
	"sync/atomic"
)

// certStore holds the current certificate, so SIGHUP can swap it without dropping connections.
type certStore struct {
	certFile, keyFile string
	current           atomic.Pointer[tls.Certificate]
}

func newCertStore(certFile, keyFile string) (*certStore, error) {
	s := &certStore{certFile: certFile, keyFile: keyFile}
	return s, s.reload()
}

func (s *certStore) reload() error {
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}
	s.current.Store(&cert)
	return nil
}

func (s *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.current.Load(), nil
}
