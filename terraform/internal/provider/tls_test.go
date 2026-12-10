package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, caKey: key, pool: x509.NewCertPool(), serial: 1}
	p.pool.AddCert(ca)
	p.write(t, "ca.pem", "CERTIFICATE", der)
	return p
}

func (p *pki) write(t *testing.T, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// issue makes a certificate signed by the CA and writes it and its key as name.pem and name-key.pem.
func (p *pki) issue(t *testing.T, name string, usage x509.ExtKeyUsage, ips ...net.IP) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name}, IPAddresses: ips, DNSNames: []string{"localhost"},
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	cert := p.write(t, name+".pem", "CERTIFICATE", der)
	keyFile := p.write(t, name+"-key.pem", "EC PRIVATE KEY", keyDER)
	pair, err := tls.LoadX509KeyPair(cert, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func (p *pki) path(name string) string { return filepath.Join(p.dir, name) }

func TestMutualTLS(t *testing.T) {
	p := newPKI(t)
	server := p.issue(t, "server", x509.ExtKeyUsageServerAuth, net.ParseIP("127.0.0.1"))
	p.issue(t, "client", x509.ExtKeyUsageClientAuth)
	f, _ := newFake(t)
	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	h := newHarness(t)
	full := map[string]any{"url": srv.URL, "token": f.token, "ca_file": p.path("ca.pem"), "cert_file": p.path("client.pem"), "key_file": p.path("client-key.pem")}
	if msg := h.configure(full); msg != "" {
		t.Fatal(msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "mtls", "name": "Over mutual TLS"})

	// Without the client certificate the server refuses the handshake; without the CA the client refuses the server.
	noCert := newHarness(t)
	if msg := noCert.configure(map[string]any{"url": srv.URL, "token": f.token, "ca_file": p.path("ca.pem")}); msg != "" {
		t.Fatal(msg)
	}
	_, msg := noCert.tryApply("org", "oauthz_org", map[string]any{"slug": "x", "name": "X"})
	contains(t, "no client certificate", msg, "Creating the organization: calling POST /api/v1/orgs")
	noCA := newHarness(t)
	if msg := noCA.configure(map[string]any{"url": srv.URL, "token": f.token, "cert_file": p.path("client.pem"), "key_file": p.path("client-key.pem")}); msg != "" {
		t.Fatal(msg)
	}
	_, msg = noCA.tryApply("org", "oauthz_org", map[string]any{"slug": "x", "name": "X"})
	contains(t, "unknown CA", msg, "certificate")

	// From the environment, as the CLI reads them.
	t.Setenv("OAUTHZ_URL", srv.URL)
	t.Setenv("OAUTHZ_TOKEN", f.token)
	t.Setenv("OAUTHZ_TOKEN_FILE", "")
	t.Setenv("OAUTHZ_CA_FILE", p.path("ca.pem"))
	t.Setenv("OAUTHZ_CERT_FILE", p.path("client.pem"))
	t.Setenv("OAUTHZ_KEY_FILE", p.path("client-key.pem"))
	env := newHarness(t)
	if msg := env.configure(map[string]any{}); msg != "" {
		t.Fatal(msg)
	}
	env.apply("org", "oauthz_org", map[string]any{"slug": "env", "name": "From env"})
}

func TestTLSSettingsRefused(t *testing.T) {
	p := newPKI(t)
	p.issue(t, "client", x509.ExtKeyUsageClientAuth)
	notPEM := filepath.Join(p.dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		s    Settings
		want string
	}{
		{Settings{URL: "https://a.example", Token: "t", CAFile: filepath.Join(p.dir, "missing.pem")}, "reading ca_file"},
		{Settings{URL: "https://a.example", Token: "t", CAFile: notPEM}, "holds no PEM certificate"},
		{Settings{URL: "https://a.example", Token: "t", CertFile: p.path("client.pem")}, "set both cert_file and key_file"},
		{Settings{URL: "https://a.example", Token: "t", KeyFile: p.path("client-key.pem")}, "set both cert_file and key_file"},
		{Settings{URL: "https://a.example", Token: "t", CertFile: p.path("client.pem"), KeyFile: p.path("ca.pem")}, "loading the client certificate"},
		{Settings{URL: "http://auth.example.com", Token: "t"}, "refusing to send a token over plain http to auth.example.com"},
		{Settings{URL: "http://10.0.0.1:8080", Token: "t"}, "plain http is allowed only to this machine"},
	} {
		_, err := NewClient(c.s)
		if err == nil {
			t.Fatalf("%+v was accepted", c.s)
		}
		contains(t, "refusal", err.Error(), c.want)
	}
	saved := systemRoots
	systemRoots = func() (*x509.CertPool, error) { return nil, os.ErrPermission }
	_, err := NewClient(Settings{URL: "https://a.example", Token: "t", CAFile: p.path("ca.pem")})
	systemRoots = saved
	if err == nil {
		t.Fatal("an unreadable system pool was ignored")
	}
	contains(t, "system pool", err.Error(), "reading the system's CA certificates: permission denied")
	for _, ok := range []string{"http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost:8080", "http://api.localhost", "https://auth.example.com"} {
		if _, err := NewClient(Settings{URL: ok, Token: "t"}); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
}

func TestLocalhostIsPinnedAndRedirectsAreNotFollowed(t *testing.T) {
	f, srv := newFake(t)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	// A localhost name is dialled at 127.0.0.1, whatever the resolver says.
	h := newHarness(t)
	if msg := h.configure(map[string]any{"url": "http://api.localhost:" + port, "token": f.token}); msg != "" {
		t.Fatal(msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "local", "name": "Local"})
	// Without a port, the scheme's: seen at the dialler, whatever listens on this machine.
	saved := dial
	t.Cleanup(func() { dial = saved })
	var dialled []string
	dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		return nil, errors.New("not dialling in this test")
	}
	for _, u := range []string{"http://localhost", "https://api.localhost"} {
		c, err := NewClient(Settings{URL: u, Token: "t"})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Do(context.Background(), http.MethodGet, "/api/v1/orgs", nil, nil); err == nil || !strings.Contains(err.Error(), "not dialling") {
			t.Fatalf("%s: %v", u, err)
		}
	}
	eq(t, "dialled", dialled, []string{"127.0.0.1:80", "127.0.0.1:443"})
	dial = saved

	// The plain listener under mutual TLS redirects to HTTPS: the token does not follow.
	var followed bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	t.Cleanup(target.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	t.Cleanup(redirect.Close)
	r := newHarness(t)
	if msg := r.configure(map[string]any{"url": redirect.URL, "token": "t"}); msg != "" {
		t.Fatal(msg)
	}
	_, msg := r.tryApply("org", "oauthz_org", map[string]any{"slug": "x", "name": "X"})
	contains(t, "redirect", msg, "redirected to "+target.URL+"/api/v1/orgs; the provider does not follow redirects")
	if followed {
		t.Fatal("the redirect was followed")
	}
}
