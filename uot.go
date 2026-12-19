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

var (
	errDisallowedUDPTarget = errors.New("forwardproxy: UDP target disallowed by ACL")
	errUoTUpstreamUnsupported = errors.New("forwardproxy: UoT is not supported when upstream proxy chaining is configured")

	extraDefaultDenyUDPCIDRs = mustParseCIDRs(
		"0.0.0.0/8",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"198.18.0.0/15",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"fc00::/7",
	)
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			panic(err)
		}
		nets = append(nets, ipNet)
	}
	return nets
}

func isExtraDefaultDenyUDPIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, ipNet := range extraDefaultDenyUDPCIDRs {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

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

// guardedPacketConn enforces forwardproxy ACL/port rules on UoT UDP packets,
// unmaps IPv4-mapped IPv6 source addresses so clients receive native IPv4 headers,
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
	n, addr, err := c.PacketConn.ReadFrom(p)
	if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil {
		if ip4 := udpAddr.IP.To4(); ip4 != nil {
			udpAddr.IP = ip4
		}
	}
	return n, addr, err
}

func (c *guardedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.checkTarget != nil {
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok || udpAddr == nil || udpAddr.IP == nil {
			return 0, fmt.Errorf("forwardproxy: invalid UDP address %v", addr)
		}
		if err := c.checkTarget(udpAddr); err != nil {
			// Drop disallowed packet without extending idle deadline or tearing down
			// multiplexed UoT tunnels (e.g. Shadowrocket v1 / PacketConn v2).
			return len(p), nil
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

func (h Handler) udpIPIsAllowed(ip net.IP) bool {
	for i, rule := range h.aclRules {
		// Prevent the implicit trailing allow-all rule from permitting special-use / metadata IPs,
		// while still honoring explicit operator allow rules placed earlier in aclRules.
		if i == len(h.aclRules)-1 && isExtraDefaultDenyUDPIP(ip) {
			if allRule, ok := rule.(*aclAllRule); ok && allRule.allow {
				return false
			}
		}
		switch rule.tryMatch(ip, "") {
		case aclDecisionDeny:
			return false
		case aclDecisionAllow:
			return true
		}
	}
	return false
}

func (h Handler) checkUDPTarget(udpAddr *net.UDPAddr) error {
	ip := udpAddr.IP
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return errDisallowedUDPTarget
	}
	if !h.portIsAllowed(strconv.Itoa(udpAddr.Port)) {
		return fmt.Errorf("forwardproxy: UDP port %d is not allowed", udpAddr.Port)
	}
	if !h.udpIPIsAllowed(ip) {
		return errDisallowedUDPTarget
	}
	return nil
}

func (h Handler) dialUoT(ctx context.Context, version int, idleTimeout time.Duration) (net.Conn, error) {
	if h.upstream != nil {
		return nil, errUoTUpstreamUnsupported
	}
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
