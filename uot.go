package forwardproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing/common/uot"
)

var errDisallowedUDPTarget = errors.New("forwardproxy: UDP target disallowed by ACL")

// isUoTHost checks whether hostPort targets SagerNet UDP-over-TCP v2 or v1 magic FQDN.
func isUoTHost(hostPort string) (version int, ok bool) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch host {
	case uot.MagicAddress: // sp.v2.udp-over-tcp.arpa (sing-box / Mihomo / NekoBox / Exclave)
		return uot.Version, true
	case uot.LegacyMagicAddress: // sp.udp-over-tcp.arpa (Shadowrocket / legacy clients)
		return uot.LegacyVersion, true
	default:
		return 0, false
	}
}

// guardedPacketConn enforces forwardproxy ACL/port rules on UoT UDP packets
// and maintains an idle read deadline so abandoned UDP sockets are reaped cleanly.
type guardedPacketConn struct {
	net.PacketConn
	idleTimeout time.Duration
	checkTarget func(addr *net.UDPAddr) error
}

func (c *guardedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.idleTimeout > 0 {
		_ = c.PacketConn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	}
	return c.PacketConn.ReadFrom(p)
}

func (c *guardedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.checkTarget != nil {
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok || udpAddr == nil || udpAddr.IP == nil {
			return 0, fmt.Errorf("forwardproxy: invalid UDP address %v", addr)
		}
		if err := c.checkTarget(udpAddr); err != nil {
			return 0, err
		}
	}
	if c.idleTimeout > 0 {
		_ = c.PacketConn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	}
	return c.PacketConn.WriteTo(p, addr)
}

// uotServerConn implements forwardproxy's closeWriter interface so dualStream
// immediately closes the UDP PacketConn when the HTTP CONNECT stream ends.
type uotServerConn struct {
	net.Conn
	pc net.PacketConn
}

func (s *uotServerConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, io.EOF
	}
	return n, err
}

func (s *uotServerConn) CloseWrite() error {
	return s.Close()
}

func (s *uotServerConn) Close() error {
	_ = s.pc.Close()
	return s.Conn.Close()
}

func (h Handler) checkUDPTarget(udpAddr *net.UDPAddr) error {
	ip := udpAddr.IP
	if ip.IsUnspecified() || ip.IsMulticast() {
		return errDisallowedUDPTarget
	}
	if !h.portIsAllowed(strconv.Itoa(udpAddr.Port)) {
		return fmt.Errorf("forwardproxy: UDP port %d is not allowed", udpAddr.Port)
	}
	if !h.hostIsAllowed("", ip) {
		return errDisallowedUDPTarget
	}
	return nil
}

func (h Handler) dialUoT(ctx context.Context, version int, idleTimeout time.Duration) (net.Conn, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", "")
	if err != nil {
		return nil, err
	}
	guarded := &guardedPacketConn{
		PacketConn:  pc,
		idleTimeout: idleTimeout,
		checkTarget: h.checkUDPTarget,
	}
	return &uotServerConn{
		Conn: uot.NewServerConn(guarded, version),
		pc:   pc,
	}, nil
}
