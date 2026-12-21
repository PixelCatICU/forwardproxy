package forwardproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	caddy "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/forwardproxy/httpclient"
)

/*
test port blocking working
test blacklist allowed
test blacklist refused with correct status
*/

func TestWhitelistAllowing(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy(caddyTestTarget.addr, resource, caddyForwardProxyWhiteListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if err = responseExpected(response, caddyTestTarget.contents[resource]); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestWhitelistBlocking(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy(caddyHTTPTestTarget.addr, resource, caddyForwardProxyWhiteListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("google.com:6451", resource, caddyForwardProxyWhiteListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}
}

func TestLocalhostDefaultForbidden(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("localhost:6451", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("127.0.0.1:808", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("[::1]:8080", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}
}

func TestLocalNetworksDefaultForbidden(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("10.0.0.0:80", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("127.222.34.1:443", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("172.16.0.1:8080", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("192.168.192.168:888", resource, caddyForwardProxyNoBlacklistOverride.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}
}

func TestBlacklistBlocking(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy(blacklistedDomain, resource, caddyForwardProxyBlackListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy(blacklistedIPv4, resource, caddyForwardProxyBlackListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}

	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy("["+blacklistedIPv6+"]:80", resource, caddyForwardProxyBlackListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusForbidden {
				t.Fatal("Expected response \"403 Forbidden\", got:", response.StatusCode)
			}
		}
	}
}

func TestBlacklistAllowing(t *testing.T) {
	const useTLS = true
	for _, httpProxyVer := range testHTTPProxyVersions {
		for _, resource := range testResources {
			response, err := getViaProxy(caddyTestTarget.addr, resource, caddyForwardProxyBlackListing.addr, httpProxyVer,
				"", useTLS)
			if err != nil {
				t.Fatal(err)
			} else if err = responseExpected(response, caddyTestTarget.contents[resource]); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Regression test for C2: default TCP/HTTP & UoT ACL must deny unspecified (0.0.0.0, ::),
// loopback, link-local / cloud IMDS (169.254.169.254, 100.100.100.200, fd00:ec2::254),
// CGNAT, FakeIP, IPv6 ULA, multicast, and NAT64 prefixes.
func TestUnifiedSSRFDefaultDeny(t *testing.T) {
	h := &Handler{}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	for _, denied := range []string{
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"127.0.0.1",
		"127.222.34.1",
		"::ffff:127.0.0.1",
		"::1",
		"10.0.0.1",
		"100.64.0.1",
		"100.100.100.200",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"172.16.0.1",
		"192.168.1.1",
		"198.18.0.1",
		"224.0.0.251",
		"240.0.0.1",
		"255.255.255.255",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::1",
		"100::1",
		"fc00::1",
		"fd00:ec2::254",
		"fe80::1",
		"fec0::1",
		"ff02::1",
	} {
		ip := net.ParseIP(denied)
		if h.hostIsAllowed(denied, ip) {
			t.Fatalf("expected default ACL to deny %s, but it was allowed", denied)
		}
	}

	for _, allowed := range []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	} {
		ip := net.ParseIP(allowed)
		if !h.hostIsAllowed(allowed, ip) {
			t.Fatalf("expected default ACL to allow public IP %s, but it was denied", allowed)
		}
	}
}

// Regression test for H2: domain ACL normalization (case-insensitive + trailing dot)
// and protection against domain-only allow rules bypassing default private/IMDS IP blocks.
func TestDomainACLNormalizationAndRebindProtection(t *testing.T) {
	hDeny := &Handler{
		ACL: []ACLRule{{Subjects: []string{"*.Evil.Example"}, Allow: false}},
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := hDeny.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	pubIP := net.ParseIP("93.184.216.34")
	for _, variant := range []string{"evil.example", "EVIL.EXAMPLE", "evil.example.", "SUB.EVIL.EXAMPLE.", "sub.Evil.Example"} {
		if hDeny.domainPreCheck(variant) {
			t.Fatalf("domainPreCheck should deny %q", variant)
		}
		if hDeny.hostIsAllowed(variant, pubIP) {
			t.Fatalf("hostIsAllowed should deny %q", variant)
		}
	}
	if !hDeny.domainPreCheck("good.example") || !hDeny.hostIsAllowed("good.example", pubIP) {
		t.Fatal("expected unrelated domain good.example to be allowed")
	}

	// Domain-only allow rule must NOT permit private/IMDS IPs (DNS rebinding protection).
	hAllowDomain := &Handler{
		ACL: []ACLRule{
			{Subjects: []string{"*.allowed.example"}, Allow: true},
			{Subjects: []string{"all"}, Allow: false},
		},
	}
	if err := hAllowDomain.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if !hAllowDomain.hostIsAllowed("app.allowed.example", pubIP) {
		t.Fatal("expected allowlisted domain with public IP to be allowed")
	}
	for _, priv := range []string{"127.0.0.1", "0.0.0.0", "169.254.169.254", "fd00:ec2::254"} {
		if hAllowDomain.hostIsAllowed("app.allowed.example", net.ParseIP(priv)) {
			t.Fatalf("domain-only allow must not bypass default private IP deny for %s", priv)
		}
	}
	if hAllowDomain.domainPreCheck("other.example") {
		t.Fatal("domainPreCheck should deny non-allowlisted domain under deny-all without IP allow rules")
	}

	// Explicit IP allow + domain allow still permits that explicit IP.
	hExplicitIP := &Handler{
		ACL: []ACLRule{
			{Subjects: []string{"127.0.0.1/32"}, Allow: true},
			{Subjects: []string{"*.allowed.example"}, Allow: true},
			{Subjects: []string{"all"}, Allow: false},
		},
	}
	if err := hExplicitIP.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if !hExplicitIP.hostIsAllowed("app.allowed.example", net.ParseIP("127.0.0.1")) {
		t.Fatal("explicit IP allow should permit 127.0.0.1")
	}
}

// Regression test for M10: RemovePadding must drain 0-payload padding frames and preserve ErrUnexpectedEOF.
func TestPaddingRemoveZeroPayloadAndTruncated(t *testing.T) {
	// Frame 1: 0 payload bytes, 5 junk bytes. Frame 2: "hello" (5 bytes), 3 junk bytes.
	var wire bytes.Buffer
	wire.Write([]byte{0x00, 0x00, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee})
	wire.Write([]byte{0x00, 0x05, 0x03})
	wire.WriteString("hello")
	wire.Write([]byte{0x11, 0x22, 0x33})

	var dst bytes.Buffer
	buf := make([]byte, 64*1024)
	if _, err := flushingIoCopy(&dst, &wire, buf, RemovePadding); err != nil {
		t.Fatalf("flushingIoCopy RemovePadding: %v", err)
	}
	if dst.String() != "hello" {
		t.Fatalf("expected %q, got %q", "hello", dst.String())
	}

	// Truncated header (2 bytes then EOF) must return io.ErrUnexpectedEOF.
	dst.Reset()
	if _, err := flushingIoCopy(&dst, bytes.NewReader([]byte{0x00, 0x05}), buf, RemovePadding); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on short header, got %v", err)
	}

	// Truncated payload with paddingSize=0 must preserve io.ErrUnexpectedEOF (not clobber with nil).
	dst.Reset()
	if _, err := flushingIoCopy(&dst, bytes.NewReader([]byte{0x00, 0x0a, 0x00, 'a', 'b'}), buf, RemovePadding); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated payload, got %v", err)
	}
}

// Regression test for M11: Provision validates AuthCredentials (preventing cred[:-1] panic),
// constant-time SHA-256 comparison works across different lengths, and probe_resistance omits replacer pollution.
func TestAuthCredentialsValidationAndProbeResist(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	// Missing ':' in JSON-configured AuthCredentials must fail Provision instead of panicking later.
	hBad := &Handler{
		AuthCredentials: [][]byte{[]byte(base64.StdEncoding.EncodeToString([]byte("nocolon")))},
	}
	if err := hBad.Provision(ctx); err == nil {
		t.Fatal("expected Provision to reject AuthCredentials missing ':'")
	}

	// Empty non-nil AuthCredentials slice (e.g. JSON "auth_credentials": []) must fail with probe_resistance.
	hEmptyAuth := &Handler{
		AuthCredentials: [][]byte{},
		ProbeResistance: &ProbeResistance{Domain: "secret.test"},
	}
	if err := hEmptyAuth.Provision(ctx); err == nil {
		t.Fatal("expected Provision to reject empty AuthCredentials with ProbeResistance")
	}

	h := &Handler{
		AuthCredentials: [][]byte{EncodeAuthCredentials("alice", "long-secret-password")},
		ProbeResistance: &ProbeResistance{Domain: "secret.test"},
	}
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Valid credentials set http.auth.user.id.
	repl := caddy.NewReplacer()
	reqOK := httptest.NewRequest(http.MethodConnect, "https://example.com:443", nil).WithContext(
		context.WithValue(context.Background(), caddy.ReplacerCtxKey, repl),
	)
	reqOK.Header.Set("Proxy-Authorization", "Basic "+string(EncodeAuthCredentials("alice", "long-secret-password")))
	if err := h.checkCredentials(reqOK); err != nil {
		t.Fatalf("expected valid credentials to pass, got %v", err)
	}
	if u, ok := repl.GetString("http.auth.user.id"); !ok || u != "alice" {
		t.Fatalf("expected http.auth.user.id=alice, got %q (ok=%v)", u, ok)
	}

	// Invalid credentials under probe_resistance must NOT pollute http.auth.user.id.
	replBad := caddy.NewReplacer()
	reqBad := httptest.NewRequest(http.MethodConnect, "https://example.com:443", nil).WithContext(
		context.WithValue(context.Background(), caddy.ReplacerCtxKey, replBad),
	)
	reqBad.Header.Set("Proxy-Authorization", "Basic "+string(EncodeAuthCredentials("evil\r\nuser", "x")))
	if err := h.checkCredentials(reqBad); err == nil {
		t.Fatal("expected invalid credentials to fail")
	}
	if _, ok := replBad.GetString("http.auth.user.id"); ok {
		t.Fatal("expected http.auth.user.id to remain unset under probe_resistance")
	}

	// Missing ReplacerCtxKey must not panic.
	reqNoRepl := httptest.NewRequest(http.MethodConnect, "https://example.com:443", nil)
	reqNoRepl.Header.Set("Proxy-Authorization", "Basic "+string(EncodeAuthCredentials("alice", "long-secret-password")))
	if err := h.checkCredentials(reqNoRepl); err != nil {
		t.Fatalf("expected valid credentials without replacer to pass without panic, got %v", err)
	}
}

// Regression test for L2: Caddyfile UoT directives and ACL file trimming/comments.
func TestCaddyfileUoTDirectivesAndACLFileComments(t *testing.T) {
	aclFile := filepath.Join(t.TempDir(), "acl.txt")
	content := "# comment line\n\n  1.2.3.4/32  \n  *.Example.Org\n"
	if err := os.WriteFile(aclFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := readLinesFromFile(aclFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0] != "1.2.3.4/32" || lines[1] != "*.Example.Org" {
		t.Fatalf("unexpected parsed ACL lines: %#v", lines)
	}

	d := caddyfile.NewTestDispenser(`forward_proxy {
		basic_auth alice pass
		probe_resistance Secret.Example.COM
		disable_uot
		uot_idle_timeout 90s
	}`)
	var h Handler
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile: %v", err)
	}
	if !h.DisableUoT || time.Duration(h.UoTIdleTimeout) != 90*time.Second || h.ProbeResistance.Domain != "secret.example.com" {
		t.Fatalf("unexpected parsed handler fields: DisableUoT=%v UoTIdleTimeout=%v ProbeDomain=%q",
			h.DisableUoT, h.UoTIdleTimeout, h.ProbeResistance.Domain)
	}
}

// Regression test for H5: HTTPConnectDialer must never return (nil, nil) on upstream failure.
func TestHTTPClientNeverReturnsNilNilOnError(t *testing.T) {
	// Upstream server that accepts TCP and immediately closes without writing HTTP response.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dialer, err := httpclient.NewHTTPConnectDialer("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
	if err == nil || conn != nil {
		t.Fatalf("expected (nil, non-nil err) when upstream closes early, got conn=%v err=%v", conn, err)
	}
}
