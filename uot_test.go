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

	// 1. Default deny rule for 127.0.0.0/8 must block loopback UDP SSRF.
	denyRule, err := newACLRule("127.0.0.0/8", false)
	if err != nil {
		t.Fatal(err)
	}
	hDeny := Handler{
		aclRules: []aclRule{denyRule, &aclAllRule{allow: true}},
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

	// 2. When ACL allows loopback (test environment), both UoT v1 and UoT v2 must round-trip cleanly.
	allowRule, err := newACLRule("127.0.0.1/32", true)
	if err != nil {
		t.Fatal(err)
	}
	hAllow := Handler{
		aclRules: []aclRule{allowRule, denyRule, &aclAllRule{allow: true}},
	}

	for _, ver := range []uint8{uot.LegacyVersion, uot.Version} {
		serverSide, clientSide := net.Pipe()
		uotSrv, err := hAllow.dialUoT(context.Background(), int(ver), 5*time.Second)
		if err != nil {
			t.Fatalf("v%d dialUoT: %v", ver, err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = dualStream(uotSrv, serverSide, serverSide, false)
		}()

		isConnect := ver == uot.Version
		uClient, err := (&uot.Client{Version: ver}).DialConn(clientSide, isConnect, dest)
		if err != nil {
			t.Fatalf("v%d DialConn: %v", ver, err)
		}

		payload := []byte("hello-naive-uot")
		if ver == uot.Version {
			if _, err := uClient.Write(payload); err != nil {
				t.Fatalf("v2 write: %v", err)
			}
		} else {
			if _, err := uClient.WriteTo(payload, echoAddr); err != nil {
				t.Fatalf("v1 writeTo: %v", err)
			}
		}

		_ = uClient.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := uClient.Read(readBuf)
		if err != nil {
			t.Fatalf("v%d read: %v", ver, err)
		}
		if !bytes.Equal(readBuf[:n], payload) {
			t.Fatalf("v%d payload mismatch: got %q want %q", ver, readBuf[:n], payload)
		}

		// Verify closing client stream triggers CloseWrite() and terminates dualStream without leaking.
		_ = clientSide.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("v%d dualStream did not exit after client close (CloseWrite leak)", ver)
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
