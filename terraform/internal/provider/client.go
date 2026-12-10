package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Settings say where the API is and how to reach it, as the provider block
// (or the environment) gives them.
type Settings struct {
	URL      string
	Token    string
	CAFile   string
	CertFile string
	KeyFile  string
	Version  string
}

// systemRoots is the system's CA pool; tests replace it.
var systemRoots = x509.SystemCertPool

// dial opens connections; tests replace it to see where the client dials.
var dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

// Client calls one tenant's management API with a bearer token.
type Client struct {
	base  string
	token string
	http  *http.Client
	agent string
}

// NewClient checks the settings and returns a client. Like the oauthz CLI it
// sends the token only over HTTPS (TLS 1.3) or to this machine, pins
// localhost names to the loopback addresses, and does not follow redirects.
func NewClient(s Settings) (*Client, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("url must be the tenant's https URL, such as https://acme.auth.example.com, not %q", s.URL)
	}
	// API paths are appended to the URL, so it may hold a path prefix but nothing after it.
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s.URL, "?#") {
		return nil, fmt.Errorf("url must not have a query or a fragment: %q", s.URL)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	pinned := ip == nil && (host == "localhost" || strings.HasSuffix(host, ".localhost"))
	if u.Scheme == "http" && !pinned && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("refusing to send a token over plain http to %s: use https (plain http is allowed only to this machine)", host)
	}
	if s.Token == "" {
		return nil, errors.New("no token: set token or token_file (or OAUTHZ_TOKEN_FILE or OAUTHZ_TOKEN) to a personal or service-account token")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if s.CAFile != "" {
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading ca_file: %w", err)
		}
		// Trusted next to the public roots, as the CLI does.
		pool, err := systemRoots()
		if err != nil {
			return nil, fmt.Errorf("reading the system's CA certificates: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s holds no PEM certificate", s.CAFile)
		}
		cfg.RootCAs = pool
	}
	if (s.CertFile == "") != (s.KeyFile == "") {
		return nil, errors.New("set both cert_file and key_file (or OAUTHZ_CERT_FILE and OAUTHZ_KEY_FILE), or neither")
	}
	if s.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading the client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	transport := &http.Transport{
		TLSClientConfig:     cfg,
		DialContext:         dial,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
		Proxy:               http.ProxyFromEnvironment,
	}
	if u.Scheme == "http" || pinned {
		// A proxy would carry a plain http token off this machine, and would
		// resolve a localhost name itself.
		transport.Proxy = nil
	}
	if pinned {
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, net.JoinHostPort("127.0.0.1", port))
		}
	}
	hc := &http.Client{
		Transport:     transport,
		Timeout:       60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{base: strings.TrimRight(u.String(), "/"), token: s.Token, http: hc, agent: "terraform-provider-oauthz/" + s.Version}, nil
}

// APIError is an RFC 9457 problem the API answered with.
type APIError struct {
	Status int
	Code   string
	Detail string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("oauthz API: %d %s: %s", e.Status, e.Code, e.Detail)
}

// IsNotFound reports whether err is the API saying the object does not exist:
// its not_found problem, not any 404 (a proxy's for an unknown route, say),
// so that state is not dropped for an object that may still be there.
func IsNotFound(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Status == http.StatusNotFound && api.Code == "not_found"
}

// Do sends `in` (when not nil) as JSON and decodes the answer into `out` (when not nil).
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encoding the request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", c.agent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("calling %s %s: %w", method, path, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("reading the answer to %s %s: %w", method, path, err)
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return &APIError{Status: res.StatusCode, Code: "redirect", Detail: fmt.Sprintf(
			"redirected to %s; the provider does not follow redirects, so the token is not sent there: check that url is the tenant's URL", res.Header.Get("Location"))}
	}
	if res.StatusCode >= 400 {
		return problem(res.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if len(data) == 0 {
		return fmt.Errorf("the answer to %s %s is empty", method, path)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding the answer to %s %s: %w", method, path, err)
	}
	return nil
}

func problem(status int, data []byte) error {
	var p struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	e := &APIError{Status: status, Code: http.StatusText(status), Detail: strings.TrimSpace(string(data))}
	if json.Unmarshal(data, &p) == nil {
		if p.Type != "" {
			e.Code = p.Type[strings.LastIndex(p.Type, "/")+1:]
		}
		if p.Detail != "" {
			e.Detail = p.Detail
		} else if p.Title != "" {
			e.Detail = p.Title
		}
	}
	return e
}
