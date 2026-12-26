package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"
)

// handshakeListener hands http.Server connections that count their own TLS handshake. http.Server runs the handshake
// in the connection's own goroutine and applies its timeout there, so a slow client never delays Accept.
type handshakeListener struct {
	net.Listener
	config   *tls.Config
	route    route
	metrics  *metrics
	refusals *refusalLog
}

func (l *handshakeListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	offered := &offerConn{Conn: raw}
	return &countedConn{Conn: tls.Server(offered, l.config), listener: l, offered: offered}, nil
}

// offerConn carries what the ClientHello offered from the TLS library's callback back to countedConn.
type offerConn struct {
	net.Conn
	offer *clientOffer // nil until a ClientHello arrives
}

// recordOffer is the config's GetConfigForClient hook. It keeps the config as it is.
func recordOffer(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if c, ok := hello.Conn.(*offerConn); ok && c.offer == nil {
		c.offer = &clientOffer{groups: slices.Clone(hello.SupportedCurves), versions: slices.Clone(hello.SupportedVersions)}
	}
	return nil, nil
}

type clientOffer struct {
	groups   []tls.CurveID
	versions []uint16
}

type countedConn struct {
	*tls.Conn
	listener *handshakeListener
	offered  *offerConn
}

// HandshakeContext is what http.Server calls before reading the first request.
func (c *countedConn) HandshakeContext(ctx context.Context) error {
	l := c.listener
	err := c.Conn.HandshakeContext(ctx)
	if err == nil {
		state := c.Conn.ConnectionState()
		// The config already guarantees this. Checked again so that a change in the TLS library fails closed.
		if state.Version >= tls.VersionTLS13 && slices.Contains(l.config.CurvePreferences, state.CurveID) {
			l.metrics.handshake(l.route.EndpointID, groupLabel(state.CurveID), accepted)
			return nil
		}
		err = errors.New("negotiated a TLS version or key exchange that is not allowed")
	}
	offer := c.offered.offer
	if offer == nil && isHangUp(err) {
		return err // a port check or a client that left: no handshake was started
	}
	group := bestOffer(offer)
	l.metrics.handshake(l.route.EndpointID, group, refused)
	l.refusals.log(l.route.EndpointID, group, refusalReason(offer, l.config, err), c.RemoteAddr())
	return err
}

func isHangUp(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}

// groupLabels is every value the "group" metric label can have besides groupOther and groupNone, best first.
var groupLabels = []struct {
	id   tls.CurveID
	name string
}{
	{tls.X25519MLKEM768, "X25519MLKEM768"},
	{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
	{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"},
	{tls.MLKEM1024, "MLKEM1024"},
	{tls.X25519, "X25519"},
	{tls.CurveP256, "P-256"},
	{tls.CurveP384, "P-384"},
	{tls.CurveP521, "P-521"},
}

const (
	groupOther = "other" // only groups this program has no name for
	groupNone  = "none"  // no groups sent, or not TLS at all
)

func groupLabel(id tls.CurveID) string {
	for _, g := range groupLabels {
		if g.id == id {
			return g.name
		}
	}
	return groupOther
}

// bestOffer names the best group a client could really have used. Post-quantum groups need TLS 1.3, so they don't
// count for a client that stops at TLS 1.2.
func bestOffer(offer *clientOffer) string {
	if offer == nil || len(offer.groups) == 0 {
		return groupNone
	}
	tls13 := slices.Contains(offer.versions, tls.VersionTLS13)
	for _, g := range groupLabels {
		if slices.Contains(offer.groups, g.id) && (tls13 || !isPostQuantum(g.id)) {
			return g.name
		}
	}
	return groupOther
}

func isPostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

func refusalReason(offer *clientOffer, cfg *tls.Config, err error) string {
	var netErr net.Error
	switch {
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case offer == nil:
		return "not a TLS client hello"
	case !slices.Contains(offer.versions, tls.VersionTLS13):
		return "client does not support TLS 1.3"
	case !slices.ContainsFunc(offer.groups, func(g tls.CurveID) bool { return slices.Contains(cfg.CurvePreferences, g) }):
		return "client offered no allowed key exchange"
	default:
		// The gateway was willing, so the client ended it. Most often it does not trust the certificate.
		return "client ended the handshake"
	}
}

// refusalLog writes one line per refused handshake, up to a limit, so a scanner can't fill the disk.
type refusalLog struct {
	out        *slog.Logger
	mu         sync.Mutex
	tokens     float64
	last       time.Time
	suppressed int
}

const (
	refusalBurst     = 20
	refusalPerSecond = 2
)

func newRefusalLog(out *slog.Logger) *refusalLog {
	return &refusalLog{out: out, tokens: refusalBurst, last: time.Now()}
}

func (r *refusalLog) log(endpoint, group, reason string, remote net.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.tokens = min(refusalBurst, r.tokens+now.Sub(r.last).Seconds()*refusalPerSecond)
	r.last = now
	if r.tokens < 1 {
		r.suppressed++
		return
	}
	r.tokens--
	host, _, _ := net.SplitHostPort(remote.String())
	attrs := []any{"endpoint", endpoint, "best_group_offered", group, "reason", reason, "client", host}
	if r.suppressed > 0 {
		attrs = append(attrs, "suppressed_before", r.suppressed)
		r.suppressed = 0
	}
	r.out.Warn("handshake refused", attrs...)
}
