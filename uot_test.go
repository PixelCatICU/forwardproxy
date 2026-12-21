package forwardproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"syscall"
	"testing"
	"time"

	caddy "github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"golang.org/x/net/http2"
)

func TestUoTHostDetection(t *testing.T) {
	if ver, ok := isUoTHost("sp.v2.udp-over-tcp.arpa:0"); !ok || ver != uot.Version {
		t.Fatalf("expected UoT v2, got ok=%v ver=%d", ok, ver)
	}
	if ver, ok := isUoTHost("SP.V2.UDP-OVER-TCP.ARPA.:443"); !ok || ver != uot.Version {
		t.Fatalf("expected case-insensitive trailing-dot UoT v2, got ok=%v ver=%d", ok, ver)
	}
	if ver, ok := isUoTHost("sp.udp-over-tcp.arpa:443"); !ok || ver != uot.LegacyVersion {
		t.Fatalf("expected UoT v1, got ok=%v ver=%d", ok, ver)
	}
	if _, ok := isUoTHost("example.com:443"); ok {
		t.Fatalf("expected non-UoT host to return false")
	}
}

func startLocalUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func TestUoTV1AndV2RoundTripAndACL(t *testing.T) {
	echoAddr := startLocalUDPEcho(t)
	dest := M.SocksaddrFromNet(echoAddr)

	// 1. Default deny rules (including extra SSRF/metadata/broadcast ranges) must block disallowed UDP targets.
	denyRule, err := newACLRule("127.0.0.0/8", false)
	if err != nil {
		t.Fatal(err)
	}
	hDeny := Handler{
		aclRules: []aclRule{denyRule, &aclAllRule{allow: true}},
	}
	for _, blockedIP := range []string{
		"127.0.0.1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"100.100.100.200",
		"198.18.0.1",
		"255.255.255.255",
		"fd00::1",
		"fd00:ec2::254",
		"0.0.0.0",
		"::",
		"64:ff9b::127.0.0.1",
		"224.0.0.251",
		"ff02::1",
	} {
		if err := hDeny.checkUDPTarget(&net.UDPAddr{IP: net.ParseIP(blockedIP), Port: 53}); err == nil {
			t.Fatalf("expected %s to be blocked by checkUDPTarget", blockedIP)
		}
	}
	if err := hDeny.checkUDPTarget(&net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}); err != nil {
		t.Fatalf("expected public IP 1.1.1.1 to be allowed, got %v", err)
	}

	serverSideDeny, clientSideDeny := net.Pipe()
	defer clientSideDeny.Close()
	uotSrvDeny, err := hDeny.dialUoT(context.Background(), uot.Version, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uotSrvDeny.Close()
	go func() {
		defer serverSideDeny.Close()
		_ = dualStream(uotSrvDeny, serverSideDeny, serverSideDeny, false)
	}()

	clientConnDeny, err := (&uot.Client{Version: uot.Version}).DialConn(clientSideDeny, true, dest)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = clientConnDeny.Write([]byte("blocked-ping"))
	_ = clientConnDeny.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	readBuf := make([]byte, 64)
	if n, rErr := clientConnDeny.Read(readBuf); rErr == nil && n > 0 {
		t.Fatalf("expected loopback UDP packet to be blocked by ACL, but got %q", string(readBuf[:n]))
	}

	// 2. When ACL allows loopback (test environment):
	//    - multiplexed UoT must survive a dropped disallowed packet (e.g. 169.254.169.254)
	//    - returned source address must be native IPv4 (4-byte IP, not ::ffff:127.0.0.1)
	allowRule, err := newACLRule("127.0.0.1/32", true)
	if err != nil {
		t.Fatal(err)
	}
	hAllow := Handler{
		aclRules: []aclRule{allowRule, denyRule, &aclAllRule{allow: true}},
	}

	for _, tc := range []struct {
		name      string
		ver       uint8
		isConnect bool
	}{
		{name: "v1-multiplexed", ver: uot.LegacyVersion, isConnect: false},
		{name: "v2-multiplexed", ver: uot.Version, isConnect: false},
		{name: "v2-connect", ver: uot.Version, isConnect: true},
	} {
		serverSide, clientSide := net.Pipe()
		uotSrv, err := hAllow.dialUoT(context.Background(), int(tc.ver), 5*time.Second)
		if err != nil {
			t.Fatalf("%s dialUoT: %v", tc.name, err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = dualStream(uotSrv, serverSide, serverSide, false)
		}()

		uClient, err := (&uot.Client{Version: tc.ver}).DialConn(clientSide, tc.isConnect, dest)
		if err != nil {
			t.Fatalf("%s DialConn: %v", tc.name, err)
		}

		payload := []byte("hello-naive-uot")
		if tc.isConnect {
			if _, err := uClient.Write(payload); err != nil {
				t.Fatalf("%s write: %v", tc.name, err)
			}
			_ = uClient.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := uClient.Read(readBuf)
			if err != nil {
				t.Fatalf("%s read: %v", tc.name, err)
			}
			if !bytes.Equal(readBuf[:n], payload) {
				t.Fatalf("%s payload mismatch: got %q want %q", tc.name, readBuf[:n], payload)
			}
		} else {
			// Send a disallowed metadata packet first; multiplexed tunnel must stay alive.
			_, _ = uClient.WriteTo([]byte("drop-me"), &net.UDPAddr{IP: net.ParseIP("169.254.169.254"), Port: 53})
			if _, err := uClient.WriteTo(payload, echoAddr); err != nil {
				t.Fatalf("%s writeTo: %v", tc.name, err)
			}
			_ = uClient.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, fromAddr, err := uClient.ReadFrom(readBuf)
			if err != nil {
				t.Fatalf("%s readFrom: %v", tc.name, err)
			}
			if !bytes.Equal(readBuf[:n], payload) {
				t.Fatalf("%s payload mismatch: got %q want %q", tc.name, readBuf[:n], payload)
			}
			udpFrom, ok := fromAddr.(*net.UDPAddr)
			if !ok || len(udpFrom.IP) != net.IPv4len {
				t.Fatalf("%s expected native 4-byte IPv4 source address, got %#v (len=%d)", tc.name, fromAddr, len(udpFrom.IP))
			}
		}

		_ = clientSide.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s dualStream did not exit after client close (CloseWrite leak)", tc.name)
		}
	}
}

func TestUoTReadMapsClosedPipeToEOF(t *testing.T) {
	h := Handler{}
	uotSrv, err := h.dialUoT(context.Background(), uot.Version, 5*time.Second)
	if err != nil {
		t.Fatalf("dialUoT: %v", err)
	}
	_ = uotSrv.Close()
	buf := make([]byte, 64)
	if _, err := uotSrv.Read(buf); err != io.EOF {
		t.Fatalf("expected io.EOF after Close, got %v", err)
	}
}

// Regression test for C1: NXDOMAIN in UoT v2 isConnect=true must close cleanly
// instead of spinning in an unkillable DNS-flooding infinite loop.
func TestUoTV2ConnectNXDOMAINClosesCleanly(t *testing.T) {
	h := Handler{
		DialTimeout: caddy.Duration(2 * time.Second),
		aclRules:    []aclRule{&aclAllRule{allow: true}},
	}
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	uotSrv, err := h.dialUoT(context.Background(), uot.Version, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uotSrv.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverSide.Close()
		_ = dualStream(uotSrv, serverSide, serverSide, false)
	}()

	// Write v2 header: isConnect=1, ATYP=0x03 (FQDN), "nonexistent.invalid", port 53
	fqdn := "nonexistent.invalid"
	var hdr bytes.Buffer
	hdr.WriteByte(1)
	hdr.WriteByte(uotSocksATYPFQDN)
	hdr.WriteByte(byte(len(fqdn)))
	hdr.WriteString(fqdn)
	_ = binary.Write(&hdr, binary.BigEndian, uint16(53))
	if _, err := clientSide.Write(hdr.Bytes()); err != nil {
		t.Fatalf("write header: %v", err)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("UoT v2 isConnect NXDOMAIN did not terminate cleanly")
	}
}

// Regression test for C1: NXDOMAIN / ACL-denied FQDN packet in multiplexed mode must drain
// its [u16 len][payload] cleanly without desynchronizing subsequent frames.
func TestUoTMultiplexedNXDOMAINAndDomainACLNoDesync(t *testing.T) {
	echoAddr := startLocalUDPEcho(t)
	allowLoopback, _ := newACLRule("127.0.0.1/32", true)
	denyBlockedDomain, _ := newACLRule("*.blocked.test", false)
	h := Handler{
		DialTimeout: caddy.Duration(2 * time.Second),
		aclRules:    []aclRule{allowLoopback, denyBlockedDomain, &aclAllRule{allow: true}},
	}

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	uotSrv, err := h.dialUoT(context.Background(), uot.Version, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uotSrv.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverSide.Close()
		_ = dualStream(uotSrv, serverSide, serverSide, false)
	}()

	// Write v2 multiplexed header: isConnect=0, 0.0.0.0:0
	var initHdr bytes.Buffer
	initHdr.WriteByte(0)
	initHdr.WriteByte(uotSocksATYPIPv4)
	initHdr.Write([]byte{0, 0, 0, 0, 0, 0})
	if _, err := clientSide.Write(initHdr.Bytes()); err != nil {
		t.Fatal(err)
	}

	// Frame 1: domain denied by ACL (case + trailing dot variation) -> must be dropped pre-DNS without desync.
	writeFQDNFrame := func(host string, port uint16, payload []byte) error {
		var f bytes.Buffer
		f.WriteByte(uotAddrFQDN)
		f.WriteByte(byte(len(host)))
		f.WriteString(host)
		_ = binary.Write(&f, binary.BigEndian, port)
		_ = binary.Write(&f, binary.BigEndian, uint16(len(payload)))
		f.Write(payload)
		_, err := clientSide.Write(f.Bytes())
		return err
	}
	if err := writeFQDNFrame("SUB.BLOCKED.TEST.", 443, []byte("blocked-domain-payload")); err != nil {
		t.Fatal(err)
	}
	// Frame 2: NXDOMAIN -> must drain payload and NOT desync stream.
	if err := writeFQDNFrame("nonexistent.invalid", 53, []byte("nxdomain-payload-bytes")); err != nil {
		t.Fatal(err)
	}
	// Frame 3: valid IPv4 packet to echoAddr -> must round-trip intact!
	var okFrame bytes.Buffer
	okFrame.WriteByte(uotAddrIPv4)
	okFrame.Write(echoAddr.IP.To4())
	_ = binary.Write(&okFrame, binary.BigEndian, uint16(echoAddr.Port))
	want := []byte("after-nxdomain-ok")
	_ = binary.Write(&okFrame, binary.BigEndian, uint16(len(want)))
	okFrame.Write(want)
	if _, err := clientSide.Write(okFrame.Bytes()); err != nil {
		t.Fatal(err)
	}

	_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	var atyp [1]byte
	if _, err := io.ReadFull(clientSide, atyp[:]); err != nil {
		t.Fatalf("read reply atyp: %v", err)
	}
	if atyp[0] != uotAddrIPv4 {
		t.Fatalf("expected IPv4 atyp 0x00, got 0x%02x", atyp[0])
	}
	var hdrRest [8]byte
	if _, err := io.ReadFull(clientSide, hdrRest[:]); err != nil {
		t.Fatalf("read reply addr+len: %v", err)
	}
	gotLen := binary.BigEndian.Uint16(hdrRest[6:8])
	got := make([]byte, gotLen)
	if _, err := io.ReadFull(clientSide, got); err != nil {
		t.Fatalf("read reply payload: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply mismatch: got %q want %q", got, want)
	}

	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dualStream did not exit")
	}
}

// Regression test for H1 & H2 on UoT: domain ACL enforcement, DNS rebinding protection, and AllowedPorts.
func TestUoTDomainACLAndAllowedPorts(t *testing.T) {
	echoAddr := startLocalUDPEcho(t)

	// 1. Domain allowlist WITHOUT explicit loopback IP allow must block "localhost" resolving to 127.0.0.1.
	allowLocalhostDomain, _ := newACLRule("localhost", true)
	denyAll, _ := newACLRule("all", false)
	hRebind := Handler{
		aclRules: []aclRule{allowLocalhostDomain, denyAll},
	}
	if err := hRebind.checkUDPTargetForHost("localhost", echoAddr); err == nil {
		t.Fatal("domain-only allow localhost should NOT bypass default loopback IP denial")
	}

	// 2. Explicit IP allow + domain allow permits localhost on AllowedPorts, and denies other ports.
	allowLoopbackIP, _ := newACLRule("127.0.0.1/32", true)
	hPorts := Handler{
		AllowedPorts: []int{echoAddr.Port},
		aclRules:     []aclRule{allowLoopbackIP, allowLocalhostDomain, denyAll},
	}
	if err := hPorts.checkUDPTargetForHost("localhost", echoAddr); err != nil {
		t.Fatalf("expected allowed port %d for localhost to pass, got %v", echoAddr.Port, err)
	}
	disallowedPort := echoAddr.Port + 1
	if disallowedPort > 65535 {
		disallowedPort = 1
	}
	if err := hPorts.checkUDPTargetForHost("localhost", &net.UDPAddr{IP: echoAddr.IP, Port: disallowedPort}); err == nil {
		t.Fatalf("expected port %d to be blocked by AllowedPorts", disallowedPort)
	}
}

// Regression test: multiplexed UoT under a domain-only allowlist (`allow *.allowed.example; deny all`)
// must accept UDP replies from the resolved peer IP while still dropping unsolicited denied IPs.
func TestUoTMultiplexedDomainAllowlistReplyRoundTrip(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	h := &Handler{
		ACL: []ACLRule{
			{Subjects: []string{"*.allowed.example"}, Allow: true},
			{Subjects: []string{"all"}, Allow: false},
		},
	}
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	resolvedIP := net.ParseIP("93.184.216.34").To4()
	// Sanity check: IP-only lookup hits `deny all`, so reply acceptance relies on recorded outbound peers.
	if h.udpIPIsAllowed(resolvedIP) {
		t.Fatal("expected IP-only check to deny 93.184.216.34 under domain-only allowlist")
	}

	mockPC := newMockLoopbackPacketConn()
	uotConn, err := h.dialUoTWithHooks(
		context.Background(),
		uot.Version,
		5*time.Second,
		func(ctx context.Context) (net.PacketConn, error) {
			return mockPC, nil
		},
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if host == "app.allowed.example" {
				return []net.IPAddr{{IP: resolvedIP}}, nil
			}
			return nil, errors.New("nxdomain")
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer uotConn.Close()

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverSide.Close()
		_ = dualStream(uotConn, serverSide, serverSide, false)
	}()

	// Write v2 multiplexed header: isConnect=0, 0.0.0.0:0
	if _, err := clientSide.Write([]byte{0, uotSocksATYPIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}

	// Inject an unsolicited packet from an unrecorded/denied IP; loopOutput must drop it.
	mockPC.ch <- mockPacket{
		data: []byte("unsolicited-spoof"),
		addr: &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4).To4(), Port: 443},
	}

	// Send FQDN packet matching `*.allowed.example`.
	host := "app.allowed.example"
	want := []byte("domain-allowlist-reply-ok")
	var frame bytes.Buffer
	frame.WriteByte(uotAddrFQDN)
	frame.WriteByte(byte(len(host)))
	frame.WriteString(host)
	_ = binary.Write(&frame, binary.BigEndian, uint16(443))
	_ = binary.Write(&frame, binary.BigEndian, uint16(len(want)))
	frame.Write(want)
	if _, err := clientSide.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}

	_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(clientSide, hdr); err != nil {
		t.Fatalf("read domain-allowlist reply hdr: %v", err)
	}
	if hdr[0] != uotAddrIPv4 || !bytes.Equal(hdr[1:5], resolvedIP) {
		t.Fatalf("unexpected reply source: atyp=0x%02x ip=%v want=%v", hdr[0], net.IP(hdr[1:5]), resolvedIP)
	}
	gotLen := int(binary.BigEndian.Uint16(hdr[7:9]))
	got := make([]byte, gotLen)
	if _, err := io.ReadFull(clientSide, got); err != nil {
		t.Fatalf("read domain-allowlist reply payload: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply mismatch: got %q want %q", got, want)
	}

	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dualStream did not exit")
	}
}

// Regression test for H3 & L4: invalid v2 header and empty FQDN must close immediately
// without pinning the socket/goroutine for idleTimeout.
func TestUoTMalformedHeaderAndEmptyFQDNCloseImmediately(t *testing.T) {
	cases := []struct {
		name    string
		version int
		payload []byte
	}{
		{name: "v2-invalid-atyp", version: uot.Version, payload: []byte{0x00, 0x99}},
		{name: "v2-empty-fqdn", version: uot.Version, payload: []byte{0x01, uotSocksATYPFQDN, 0x00, 0x00, 0x35}},
		{name: "v1-empty-fqdn", version: uot.LegacyVersion, payload: []byte{uotAddrFQDN, 0x00, 0x00, 0x35, 0x00, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := Handler{aclRules: []aclRule{&aclAllRule{allow: true}}}
			serverSide, clientSide := net.Pipe()
			defer clientSide.Close()

			// Long idleTimeout proves immediate teardown rather than waiting for idleTimeout.
			uotSrv, err := h.dialUoT(context.Background(), tc.version, 30*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer uotSrv.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				defer serverSide.Close()
				_ = dualStream(uotSrv, serverSide, serverSide, false)
			}()

			_, _ = clientSide.Write(tc.payload)
			select {
			case <-done:
			case <-time.After(1 * time.Second):
				t.Fatalf("%s did not close immediately on malformed header", tc.name)
			}
		})
	}
}

// Regression test for H3: UoT v2 isConnect=true must drop UDP datagrams from any sender
// other than the connected destination (preventing off-path/local source spoofing).
func TestUoTV2ConnectRejectsSpoofedSource(t *testing.T) {
	echoAddr := startLocalUDPEcho(t)
	spoofer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spoofer.Close()

	allowLoopback, _ := newACLRule("127.0.0.1/32", true)
	h := Handler{aclRules: []aclRule{allowLoopback, &aclAllRule{allow: true}}}

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	uotSrv, err := h.dialUoT(context.Background(), uot.Version, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uotSrv.Close()

	go func() {
		defer serverSide.Close()
		_ = dualStream(uotSrv, serverSide, serverSide, false)
	}()

	uClient, err := (&uot.Client{Version: uot.Version}).DialConn(clientSide, true, M.SocksaddrFromNet(echoAddr))
	if err != nil {
		t.Fatal(err)
	}

	// Wait until server opens its UDP socket.
	var srvUDP *net.UDPAddr
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if addr, ok := uotSrv.LocalAddr().(*net.UDPAddr); ok && addr != nil && addr.Port > 0 {
			srvUDP = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: addr.Port}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if srvUDP == nil {
		t.Fatal("server did not open UDP socket")
	}

	// Inject spoofed packets from a different local UDP port.
	for i := 0; i < 3; i++ {
		if _, err := spoofer.WriteTo([]byte("spoofed-packet"), srvUDP); err != nil {
			t.Fatalf("spoofer write: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)

	// Send legitimate packet; client must ONLY receive the legitimate echo.
	want := []byte("legit-echo")
	if _, err := uClient.Write(want); err != nil {
		t.Fatal(err)
	}
	_ = uClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := uClient.Read(buf)
	if err != nil {
		t.Fatalf("read legit reply: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("received spoofed or corrupted packet: got %q want %q", buf[:n], want)
	}
}

// In-memory PacketConn for testing 65507-byte UDP payloads and transient WriteTo errors
// independent of OS loopback maxdgram sysctls (e.g. macOS 9216B default).
type mockLoopbackPacketConn struct {
	mu           sync.Mutex
	closed       bool
	failNextErr  error
	readDeadline time.Time
	ch           chan mockPacket
}

type mockPacket struct {
	data []byte
	addr *net.UDPAddr
}

func newMockLoopbackPacketConn() *mockLoopbackPacketConn {
	return &mockLoopbackPacketConn{ch: make(chan mockPacket, 8)}
}

func (m *mockLoopbackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		dl := m.readDeadline
		m.mu.Unlock()

		var timer *time.Timer
		var timeoutCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			timeoutCh = timer.C
		}

		select {
		case pkt, ok := <-m.ch:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return 0, nil, net.ErrClosed
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-timeoutCh:
			return 0, nil, osTimeoutErr{}
		}
	}
}

func (m *mockLoopbackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return 0, net.ErrClosed
	}
	if m.failNextErr != nil {
		err := m.failNextErr
		m.failNextErr = nil
		m.mu.Unlock()
		return 0, err
	}
	m.mu.Unlock()

	cp := append([]byte(nil), p...)
	udpAddr := addr.(*net.UDPAddr)
	m.ch <- mockPacket{
		data: cp,
		addr: &net.UDPAddr{IP: append(net.IP(nil), udpAddr.IP...), Port: udpAddr.Port},
	}
	return len(p), nil
}

func (m *mockLoopbackPacketConn) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.ch)
	}
	m.mu.Unlock()
	return nil
}

func (m *mockLoopbackPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
}
func (m *mockLoopbackPacketConn) SetDeadline(t time.Time) error      { return m.SetReadDeadline(t) }
func (m *mockLoopbackPacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (m *mockLoopbackPacketConn) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.readDeadline = t
	m.mu.Unlock()
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

// Regression test for M1 (>16 KiB up to 65507 B payload parity with Rust clients) and
// H4 (transient WriteTo error must NOT kill a multiplexed UoT tunnel).
func TestUoTMaxPayload65507AndTransientWriteError(t *testing.T) {
	if isFatalUDPSocketError(syscall.ENETUNREACH) || isFatalUDPSocketError(&net.AddrError{Err: "mismatched"}) {
		t.Fatal("transient/address-family errors must not be treated as fatal socket errors")
	}
	if !isFatalUDPSocketError(net.ErrClosed) || !isFatalUDPSocketError(syscall.EBADF) {
		t.Fatal("closed/EBADF socket errors must be treated as fatal")
	}

	mockPC := newMockLoopbackPacketConn()
	mockPC.failNextErr = &net.OpError{Op: "write", Net: "udp", Err: syscall.ENETUNREACH}

	h := Handler{aclRules: []aclRule{&aclAllRule{allow: true}}}
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	uotSrv, err := h.dialUoTWithHooks(context.Background(), uot.Version, 5*time.Second, func(ctx context.Context) (net.PacketConn, error) {
		return mockPC, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer uotSrv.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverSide.Close()
		_ = dualStream(uotSrv, serverSide, serverSide, false)
	}()

	// Write v2 multiplexed header: isConnect=0, 0.0.0.0:0
	_, err = clientSide.Write([]byte{0, uotSocksATYPIPv4, 0, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}

	// First packet triggers ENETUNREACH -> multiplexed tunnel must survive!
	dstIP := net.IPv4(1, 1, 1, 1).To4()
	writeIPv4Frame := func(payload []byte) error {
		hdr := make([]byte, 9)
		hdr[0] = uotAddrIPv4
		copy(hdr[1:5], dstIP)
		binary.BigEndian.PutUint16(hdr[5:7], 443)
		binary.BigEndian.PutUint16(hdr[7:9], uint16(len(payload)))
		if _, err := clientSide.Write(hdr); err != nil {
			return err
		}
		_, err := clientSide.Write(payload)
		return err
	}
	if err := writeIPv4Frame([]byte("will-hit-enetunreach")); err != nil {
		t.Fatal(err)
	}

	// Second packet is full 65507-byte payload (> 16 KiB old sing buffer limit).
	bigPayload := bytes.Repeat([]byte("A"), maxUoTPayloadSize)
	bigPayload[0] = 'S'
	bigPayload[len(bigPayload)-1] = 'E'
	if err := writeIPv4Frame(bigPayload); err != nil {
		t.Fatal(err)
	}

	_ = clientSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(clientSide, hdr); err != nil {
		t.Fatalf("read 65507B reply hdr: %v", err)
	}
	gotLen := int(binary.BigEndian.Uint16(hdr[7:9]))
	if gotLen != maxUoTPayloadSize {
		t.Fatalf("expected reply length %d, got %d", maxUoTPayloadSize, gotLen)
	}
	got := make([]byte, gotLen)
	if _, err := io.ReadFull(clientSide, got); err != nil {
		t.Fatalf("read 65507B reply body: %v", err)
	}
	if !bytes.Equal(got, bigPayload) {
		t.Fatal("65507-byte payload round-trip mismatch")
	}

	// Oversized length (65508 > 65507) must close the tunnel cleanly.
	badHdr := []byte{uotAddrIPv4, 1, 1, 1, 1, 0x01, 0xbb, 0xff, 0xe4} // 0xffe4 == 65508
	_, _ = clientSide.Write(badHdr)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("oversized 65508B UoT frame did not close tunnel")
	}
}

func TestUoTUpstreamDisableAndIdleTimeout(t *testing.T) {
	u, _ := url.Parse("https://127.0.0.1:443")
	hUps := Handler{upstream: u}
	if _, err := hUps.dialUoT(context.Background(), uot.Version, time.Second); !errors.Is(err, errUoTUpstreamUnsupported) {
		t.Fatalf("expected errUoTUpstreamUnsupported, got %v", err)
	}

	hDisabled := Handler{DisableUoT: true}
	if _, err := hDisabled.dialUoT(context.Background(), uot.Version, time.Second); !errors.Is(err, errUoTDisabled) {
		t.Fatalf("expected errUoTDisabled, got %v", err)
	}

	// Idle timeout before v2 header arrives must reap cleanly.
	hIdle := Handler{aclRules: []aclRule{&aclAllRule{allow: true}}}
	uotSrv, err := hIdle.dialUoT(context.Background(), uot.Version, 120*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	start := time.Now()
	_, err = uotSrv.Read(buf)
	if err != io.EOF {
		t.Fatalf("expected io.EOF on pre-header idle timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle timeout took too long: %v", elapsed)
	}
}

// End-to-end HTTP/2 ServeHTTP test verifying:
// 1. Unauthenticated CONNECT to UoT magic hosts under probe_resistance falls through to decoy handler.
// 2. Authenticated CONNECT to sp.v2.udp-over-tcp.arpa:443 with Naive Padding header tunnels UDP end-to-end.
func TestUoTHTTP2ServeHTTPProbeResistAndPadding(t *testing.T) {
	echoAddr := startLocalUDPEcho(t)

	h := &Handler{
		AuthCredentials: [][]byte{EncodeAuthCredentials("alice", "s3cr3t")},
		ProbeResistance: &ProbeResistance{Domain: "secret.example.invalid"},
		ACL:             []ACLRule{{Subjects: []string{"127.0.0.1/32"}, Allow: true}},
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	const decoyBody = "decoy-site-ok"
	decoyNext := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("X-Decoy", "yes")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(decoyBody))
		return nil
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		if err := h.ServeHTTP(w, r, decoyNext); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	dialH2 := func() *http2.ClientConn {
		raw, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		})
		if err != nil {
			t.Fatalf("tls dial: %v", err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		cc, err := (&http2.Transport{}).NewClientConn(raw)
		if err != nil {
			t.Fatalf("h2 client conn: %v", err)
		}
		return cc
	}

	// 1. Unauthenticated prober probing both UoT v2 and v1 magic hosts must get exact decoy response.
	for _, magic := range []string{"sp.v2.udp-over-tcp.arpa:443", "sp.udp-over-tcp.arpa:443"} {
		cc := dialH2()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Host: magic},
			Host:   magic,
			Header: http.Header{
				"Proxy-Authorization": []string{"Basic " + string(EncodeAuthCredentials("wrong", "creds"))},
			},
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("unauth probe %s: %v", magic, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || string(body) != decoyBody || resp.Header.Get("X-Decoy") != "yes" {
			t.Fatalf("unauth probe %s leaked proxy behavior: status=%d decoy=%q body=%q", magic, resp.StatusCode, resp.Header.Get("X-Decoy"), body)
		}
		if resp.Header.Get("Padding") != "" {
			t.Fatalf("unauth probe %s leaked Padding header", magic)
		}
	}

	// 2. Authenticated HTTP/2 CONNECT to sp.v2.udp-over-tcp.arpa:443 WITH Naive Padding header.
	cc := dialH2()
	pr, pw := io.Pipe()
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: "sp.v2.udp-over-tcp.arpa:443"},
		Host:   "sp.v2.udp-over-tcp.arpa:443",
		Header: http.Header{
			"Proxy-Authorization": []string{"Basic " + string(EncodeAuthCredentials("alice", "s3cr3t"))},
			"Padding":             []string{"~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"},
		},
		Body: pr,
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("auth UoT CONNECT: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Padding") == "" {
		t.Fatalf("expected 200 OK with Padding header, got status=%d padding=%q", resp.StatusCode, resp.Header.Get("Padding"))
	}

	// Send Naive-padded frame containing UoT v2 isConnect=1 header + echo payload.
	var inner bytes.Buffer
	inner.WriteByte(1) // isConnect = true
	inner.WriteByte(uotSocksATYPIPv4)
	inner.Write(echoAddr.IP.To4())
	_ = binary.Write(&inner, binary.BigEndian, uint16(echoAddr.Port))
	want := []byte("padded-h2-uot-v2")
	_ = binary.Write(&inner, binary.BigEndian, uint16(len(want)))
	inner.Write(want)

	// Wrap inner bytes in Naive Padding v1 frame: [len_hi, len_lo, pad_len, inner..., zeros...]
	var padded bytes.Buffer
	padLen := byte(12)
	padded.WriteByte(byte(inner.Len() >> 8))
	padded.WriteByte(byte(inner.Len() & 0xff))
	padded.WriteByte(padLen)
	padded.Write(inner.Bytes())
	padded.Write(make([]byte, padLen))
	if _, err := pw.Write(padded.Bytes()); err != nil {
		t.Fatalf("write padded UoT frame: %v", err)
	}

	// Read Naive-padded response frame from server, unpad it, and decode UoT v2 connected reply.
	var padHdr [3]byte
	if _, err := io.ReadFull(resp.Body, padHdr[:]); err != nil {
		t.Fatalf("read padded response hdr: %v", err)
	}
	pPayloadLen := int(padHdr[0])*256 + int(padHdr[1])
	pPadLen := int(padHdr[2])
	pPayload := make([]byte, pPayloadLen)
	if _, err := io.ReadFull(resp.Body, pPayload); err != nil {
		t.Fatalf("read padded response body: %v", err)
	}
	if pPadLen > 0 {
		if _, err := io.ReadFull(resp.Body, make([]byte, pPadLen)); err != nil {
			t.Fatalf("read response padding: %v", err)
		}
	}
	if len(pPayload) < 2 {
		t.Fatalf("short UoT reply: %x", pPayload)
	}
	uotLen := int(binary.BigEndian.Uint16(pPayload[:2]))
	if !bytes.Equal(pPayload[2:2+uotLen], want) {
		t.Fatalf("padded H2 UoT reply mismatch: got %q want %q", pPayload[2:2+uotLen], want)
	}
	_ = pw.Close()
}
