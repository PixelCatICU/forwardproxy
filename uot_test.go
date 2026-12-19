package forwardproxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

func TestUoTHostDetection(t *testing.T) {
	if ver, ok := isUoTHost("sp.v2.udp-over-tcp.arpa:0"); !ok || ver != uot.Version {
		t.Fatalf("expected UoT v2, got ok=%v ver=%d", ok, ver)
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
		buf := make([]byte, 4096)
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
		"169.254.169.254",
		"100.100.100.200",
		"255.255.255.255",
		"fd00::1",
		"0.0.0.0",
		"224.0.0.251",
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
