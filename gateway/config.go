package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const defaultAdminListen = "127.0.0.1:9464"

type config struct {
	CertFile    string  `json:"cert_file"` // relative paths start at the config file's folder
	KeyFile     string  `json:"key_file"`
	AdminListen string  `json:"admin_listen"`
	Routes      []route `json:"routes"`

	// UpstreamTLS is for https upstreams with a private CA. With it, that hop needs the hybrid key exchange too.
	UpstreamTLS *upstreamTLS `json:"upstream_tls"`

	// DrainSeconds is how long the gateway keeps serving after SIGTERM while /healthz already answers 503, so a load
	// balancer can send new clients to another gateway first.
	DrainSeconds int `json:"drain_seconds"`
}

type upstreamTLS struct {
	CAFile   string `json:"ca_file"`
	CertFile string `json:"cert_file"` // optional: the certificate this gateway shows to the services (mutual TLS)
	KeyFile  string `json:"key_file"`
}

type route struct {
	EndpointID     string   `json:"endpoint_id"`
	Listen         string   `json:"listen"`
	Upstream       string   `json:"upstream"`
	AllowClassical bool     `json:"allow_classical"`
	BlockPaths     []string `json:"block_paths"`

	// Lets this route send plain HTTP to another machine. Off by default, because the traffic would then cross the
	// network unencrypted behind the gateway, which is what the gateway is there to prevent.
	AllowRemotePlaintextUpstream bool `json:"allow_remote_plaintext_upstream"`

	upstreamURL *url.URL
}

func loadConfig(path string) (*config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := parseConfig(f)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	files := []*string{&cfg.CertFile, &cfg.KeyFile}
	if u := cfg.UpstreamTLS; u != nil {
		files = append(files, &u.CAFile, &u.CertFile, &u.KeyFile)
	}
	for _, p := range files {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	return cfg, nil
}

func parseConfig(r io.Reader) (*config, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	cfg := &config{AdminListen: defaultAdminListen}
	if err := dec.Decode(cfg); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the config object")
	}
	return cfg, cfg.validate()
}

func (c *config) validate() error {
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("cert_file and key_file are required")
	}
	if u := c.UpstreamTLS; u != nil {
		if u.CAFile == "" {
			return errors.New("upstream_tls: ca_file is required")
		}
		if (u.CertFile == "") != (u.KeyFile == "") {
			return errors.New("upstream_tls: cert_file and key_file belong together")
		}
	}
	if c.DrainSeconds < 0 || c.DrainSeconds > 300 {
		return errors.New("drain_seconds must be between 0 and 300")
	}
	if err := checkListen(c.AdminListen); err != nil {
		return fmt.Errorf("admin_listen: %w", err)
	}
	if len(c.Routes) == 0 {
		return errors.New("at least one route is required")
	}
	ids := map[string]bool{}
	taken := map[string]string{c.AdminListen: "admin_listen"} // listen address -> who uses it
	for i := range c.Routes {
		r := &c.Routes[i]
		if r.EndpointID == "" {
			return fmt.Errorf("routes[%d]: endpoint_id is required", i)
		}
		if ids[r.EndpointID] {
			return fmt.Errorf("route %s: endpoint_id is used twice", r.EndpointID)
		}
		ids[r.EndpointID] = true
		if err := r.validate(); err != nil {
			return fmt.Errorf("route %s: %w", r.EndpointID, err)
		}
		for addr, owner := range taken {
			if overlap(addr, r.Listen) {
				return fmt.Errorf("route %s: %s is already used by %s", r.EndpointID, r.Listen, owner)
			}
		}
		taken[r.Listen] = r.EndpointID
	}
	for _, r := range c.Routes {
		for addr, owner := range taken {
			if isLoopbackHost(r.upstreamURL.Hostname()) && overlap(addr, net.JoinHostPort("127.0.0.1", r.upstreamURL.Port())) {
				return fmt.Errorf("route %s: upstream points back at this gateway (%s)", r.EndpointID, owner)
			}
		}
	}
	return nil
}

// overlap tells whether two listen addresses would collide. The same port on two different addresses is fine: the
// gateway can use a public address while the service keeps the port on loopback.
func overlap(a, b string) bool {
	hostA, portA, _ := net.SplitHostPort(a)
	hostB, portB, _ := net.SplitHostPort(b)
	return portA == portB &&
		(hostA == hostB || isWildcard(hostA) || isWildcard(hostB) || isLoopbackHost(hostA) && isLoopbackHost(hostB))
}

func isWildcard(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "" || err == nil && ip.IsUnspecified()
}

func (r *route) validate() error {
	if err := checkListen(r.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	u, err := url.Parse(r.Upstream)
	if err != nil {
		return errors.New("upstream is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("upstream must start with http:// or https://")
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("upstream must be only scheme, host and port, like http://127.0.0.1:8081")
	}
	if u.Port() != "" && !validPort(u.Port()) {
		return errors.New("upstream has a bad port")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !r.AllowRemotePlaintextUpstream {
		return fmt.Errorf("upstream %s is plain HTTP to another machine, so the traffic would cross the network "+
			"unencrypted behind the gateway. Run the gateway next to the service, use https, or set "+
			"allow_remote_plaintext_upstream to accept it", r.Upstream)
	}
	for _, p := range r.BlockPaths {
		if !strings.HasPrefix(p, "/") || strings.Trim(p, "/") == "" || strings.ContainsAny(p, `%\;?#`) ||
			strings.Contains(p, "//") || strings.Contains(p, "/.") {
			return fmt.Errorf("block_paths: %q must be a plain path like /internal/", p)
		}
	}
	u.Path = ""
	r.upstreamURL = u
	return nil
}

func checkListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q must be host:port", addr)
	}
	if !validPort(port) {
		return fmt.Errorf("%q has a bad port", addr)
	}
	if host != "" && host != "localhost" {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("%q must use an IP address", addr)
		}
	}
	return nil
}

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func isLoopbackAddr(addr string) bool {
	host, _, _ := net.SplitHostPort(addr)
	return isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
