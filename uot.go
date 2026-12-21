package forwardproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/uot"
)

const (
	// UoT v2 request header uses RFC1928 SOCKS5 ATYP bytes.
	uotSocksATYPIPv4 byte = 0x01
	uotSocksATYPFQDN byte = 0x03
	uotSocksATYPIPv6 byte = 0x04

	// UoT v1 and v2 multiplexed packet frames use SagerNet AddrParser ATYP bytes.
	uotAddrIPv4 byte = 0x00
	uotAddrIPv6 byte = 0x01
	uotAddrFQDN byte = 0x02

	// Maximum IPv4 UDP payload size (65535 - 20 IPv4 hdr - 8 UDP hdr),
	// matching companion Rust clients (openwrt-naive-uot & naive-uot-client).
	maxUoTPayloadSize = 65507

	// Headroom before received UDP payloads so reply frames are encoded in-place
	// without extra copies: max reply header is 1 (ATYP) + 16 (IPv6) + 2 (port) + 2 (len) = 21 bytes.
	uotReplyHeadroom = 24

	defaultUoTIdleTimeout    = 2 * time.Minute
	defaultUoTDNSTimeout     = 5 * time.Second
	maxMultiplexedDNSTimeout = 5 * time.Second
	maxAllowedPeerIPs        = 4096
)

var (
	errDisallowedUDPTarget    = errors.New("forwardproxy: UDP target disallowed by ACL")
	errUoTUpstreamUnsupported = errors.New("forwardproxy: UoT is not supported when upstream proxy chaining is configured")
	errUoTDisabled            = errors.New("forwardproxy: UoT is disabled")
	errInvalidUoTHeader       = errors.New("forwardproxy: invalid UoT address header")
	errUoTUnsupportedVersion  = errors.New("forwardproxy: unsupported UoT version")

	uotPayloadPool = sync.Pool{
		New: func() any {
			b := make([]byte, maxUoTPayloadSize)
			return &b
		},
	}

	// +1 byte past maxUoTPayloadSize lets us detect oversized datagrams cleanly.
	uotReplyFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, uotReplyHeadroom+maxUoTPayloadSize+1)
			return &b
		},
	}
)

// isUoTHost checks whether hostPort targets SagerNet UDP-over-TCP v2 or v1 magic FQDN.
func isUoTHost(hostPort string) (version int, ok bool) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch host {
	case uot.MagicAddress: // sp.v2.udp-over-tcp.arpa (sing-box / Mihomo / NekoBox / Exclave / naive-uot)
		return uot.Version, true
	case uot.LegacyMagicAddress: // sp.udp-over-tcp.arpa (Shadowrocket / legacy clients)
		return uot.LegacyVersion, true
	default:
		return 0, false
	}
}

type uotTarget struct {
	ip   net.IP
	fqdn string
	port uint16
}

func readUoTAddr(r *bufio.Reader, ipv4Byte, ipv6Byte, fqdnByte byte) (uotTarget, error) {
	atyp, err := r.ReadByte()
	if err != nil {
		return uotTarget{}, err
	}
	var target uotTarget
	switch atyp {
	case ipv4Byte:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return uotTarget{}, err
		}
		target.ip = net.IPv4(buf[0], buf[1], buf[2], buf[3]).To4()
		target.port = binary.BigEndian.Uint16(buf[4:6])
	case ipv6Byte:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return uotTarget{}, err
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, buf[:16])
		target.ip = canonicalIP(ip)
		target.port = binary.BigEndian.Uint16(buf[16:18])
	case fqdnByte:
		fqdnLen, err := r.ReadByte()
		if err != nil {
			return uotTarget{}, err
		}
		if fqdnLen == 0 {
			return uotTarget{}, errInvalidUoTHeader
		}
		domainBuf := make([]byte, int(fqdnLen)+2)
		if _, err := io.ReadFull(r, domainBuf); err != nil {
			return uotTarget{}, err
		}
		target.fqdn = string(domainBuf[:fqdnLen])
		target.port = binary.BigEndian.Uint16(domainBuf[fqdnLen:])
		if ip := net.ParseIP(target.fqdn); ip != nil {
			target.ip = canonicalIP(ip)
			target.fqdn = ""
		}
	default:
		return uotTarget{}, fmt.Errorf("%w: unknown ATYP 0x%02x", errInvalidUoTHeader, atyp)
	}
	return target, nil
}

func readUoTV2Request(r *bufio.Reader) (bool, uotTarget, error) {
	flag, err := r.ReadByte()
	if err != nil {
		return false, uotTarget{}, err
	}
	dest, err := readUoTAddr(r, uotSocksATYPIPv4, uotSocksATYPIPv6, uotSocksATYPFQDN)
	if err != nil {
		return false, uotTarget{}, err
	}
	return flag != 0, dest, nil
}

func readUoTPacketAddr(r *bufio.Reader) (uotTarget, error) {
	return readUoTAddr(r, uotAddrIPv4, uotAddrIPv6, uotAddrFQDN)
}

func isFatalUDPSocketError(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, syscall.EBADF)
}

// uotServerConn implements a self-contained, race-free SagerNet UoT v1/v2 server
// stream with full 65507-byte UDP payloads, domain+IP SSRF/ACL enforcement,
// source-address verification in isConnect mode, and clean half-close teardown
// (implementing closeWriter so dualStream reaps the UDP socket when the client closes).
type uotServerConn struct {
	handler      Handler
	ctx          context.Context
	cancel       context.CancelFunc
	version      int
	idleTimeout  time.Duration
	listenPacket func(ctx context.Context) (net.PacketConn, error)
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)

	inputReader  *io.PipeReader
	inputWriter  *io.PipeWriter
	outputReader *io.PipeReader
	outputWriter *io.PipeWriter

	lastActivity atomic.Int64

	peerMu          sync.RWMutex
	allowedPeerIPs  map[netip.Addr]struct{}
	allowedPeerRing []netip.Addr
	allowedPeerIdx  int

	closeOnce  sync.Once
	headerOnce sync.Once
	headerDone chan struct{}
	pcMu       sync.Mutex
	pc         net.PacketConn
	closed     bool
}

func (s *uotServerConn) recordAllowedPeerIP(ip net.IP) {
	addr, ok := netip.AddrFromSlice(canonicalIP(ip))
	if !ok {
		return
	}
	addr = addr.Unmap()
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if s.allowedPeerIPs == nil {
		s.allowedPeerIPs = make(map[netip.Addr]struct{})
	}
	if _, exists := s.allowedPeerIPs[addr]; exists {
		return
	}
	if len(s.allowedPeerRing) < maxAllowedPeerIPs {
		s.allowedPeerRing = append(s.allowedPeerRing, addr)
	} else {
		delete(s.allowedPeerIPs, s.allowedPeerRing[s.allowedPeerIdx])
		s.allowedPeerRing[s.allowedPeerIdx] = addr
		s.allowedPeerIdx = (s.allowedPeerIdx + 1) % maxAllowedPeerIPs
	}
	s.allowedPeerIPs[addr] = struct{}{}
}

func (s *uotServerConn) isRecordedPeerIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(canonicalIP(ip))
	if !ok {
		return false
	}
	addr = addr.Unmap()
	s.peerMu.RLock()
	_, exists := s.allowedPeerIPs[addr]
	s.peerMu.RUnlock()
	return exists
}

func (s *uotServerConn) Read(p []byte) (int, error) {
	n, err := s.outputReader.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, io.EOF
	}
	return n, err
}

func (s *uotServerConn) Write(p []byte) (int, error) {
	return s.inputWriter.Write(p)
}

// CloseWrite terminates the UoT session when the client half-closes its write side,
// preventing idle UDP sockets from lingering after the CONNECT request body ends.
func (s *uotServerConn) CloseWrite() error {
	return s.Close()
}

func (s *uotServerConn) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.inputReader.Close()
		_ = s.inputWriter.Close()
		_ = s.outputReader.Close()
		_ = s.outputWriter.Close()

		s.pcMu.Lock()
		s.closed = true
		pc := s.pc
		s.pcMu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	})
	return nil
}

func (s *uotServerConn) LocalAddr() net.Addr {
	s.pcMu.Lock()
	pc := s.pc
	s.pcMu.Unlock()
	if pc != nil {
		return pc.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (s *uotServerConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{}
}

func (s *uotServerConn) SetDeadline(t time.Time) error {
	return nil
}

func (s *uotServerConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (s *uotServerConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (s *uotServerConn) dnsTimeout(isConnect bool) time.Duration {
	d := time.Duration(s.handler.DialTimeout)
	if d <= 0 {
		d = defaultUoTDNSTimeout
	}
	if !isConnect && d > maxMultiplexedDNSTimeout {
		d = maxMultiplexedDNSTimeout
	}
	return d
}

func (s *uotServerConn) resolveAndCheckTarget(target uotTarget, isConnect bool) (*net.UDPAddr, error) {
	if !s.handler.portIsAllowed(strconv.Itoa(int(target.port))) {
		return nil, fmt.Errorf("forwardproxy: UDP port %d is not allowed", target.port)
	}
	if target.fqdn == "" {
		udpAddr := &net.UDPAddr{IP: canonicalIP(target.ip), Port: int(target.port)}
		if err := s.handler.checkUDPTargetForHost("", udpAddr); err != nil {
			return nil, err
		}
		return udpAddr, nil
	}

	if !s.handler.domainPreCheck(target.fqdn) {
		return nil, errDisallowedUDPTarget
	}

	resolveCtx, cancel := context.WithTimeout(s.ctx, s.dnsTimeout(isConnect))
	lookup := net.DefaultResolver.LookupIPAddr
	if s.lookupIPAddr != nil {
		lookup = s.lookupIPAddr
	}
	ipAddrs, err := lookup(resolveCtx, target.fqdn)
	cancel()
	if err != nil {
		return nil, err
	}
	for _, ipAddr := range ipAddrs {
		udpAddr := &net.UDPAddr{
			IP:   canonicalIP(ipAddr.IP),
			Port: int(target.port),
			Zone: ipAddr.Zone,
		}
		if err := s.handler.checkUDPTargetForHost(target.fqdn, udpAddr); err == nil {
			return udpAddr, nil
		}
	}
	return nil, errDisallowedUDPTarget
}

func (s *uotServerConn) openPacketConn() (net.PacketConn, error) {
	var (
		pc  net.PacketConn
		err error
	)
	if s.listenPacket != nil {
		pc, err = s.listenPacket(s.ctx)
	} else {
		var lc net.ListenConfig
		pc, err = lc.ListenPacket(s.ctx, "udp", "")
	}
	if err != nil {
		return nil, err
	}
	s.pcMu.Lock()
	if s.closed {
		s.pcMu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	s.pc = pc
	s.pcMu.Unlock()
	s.headerOnce.Do(func() { close(s.headerDone) })
	return pc, nil
}

func (s *uotServerConn) loopInput() {
	defer s.Close()

	br := bufio.NewReaderSize(s.inputReader, 8192)

	var (
		isConnect     bool
		connectedAddr *net.UDPAddr
	)
	if s.version == uot.Version {
		reqConnect, reqDest, err := readUoTV2Request(br)
		if err != nil {
			return
		}
		isConnect = reqConnect
		if isConnect {
			resolved, err := s.resolveAndCheckTarget(reqDest, true)
			if err != nil {
				return
			}
			connectedAddr = resolved
		}
	}

	pc, err := s.openPacketConn()
	if err != nil {
		return
	}

	s.lastActivity.Store(time.Now().UnixNano())
	// isConnect and connectedAddr are immutable values passed after v2 header parsing -> race-free.
	go s.loopOutput(pc, isConnect, connectedAddr)

	payloadPtr := uotPayloadPool.Get().(*[]byte)
	defer uotPayloadPool.Put(payloadPtr)
	payloadBuf := *payloadPtr

	var lenBuf [2]byte
	for {
		var rawDest uotTarget
		if !isConnect {
			rawDest, err = readUoTPacketAddr(br)
			if err != nil {
				return
			}
		}

		if _, err = io.ReadFull(br, lenBuf[:]); err != nil {
			return
		}
		payloadLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if payloadLen > maxUoTPayloadSize {
			return
		}

		payload := payloadBuf[:payloadLen]
		if payloadLen > 0 {
			if _, err = io.ReadFull(br, payload); err != nil {
				return
			}
		}

		if s.ctx.Err() != nil {
			return
		}

		var targetAddr *net.UDPAddr
		if isConnect {
			targetAddr = connectedAddr
		} else {
			targetAddr, err = s.resolveAndCheckTarget(rawDest, false)
			if err != nil {
				// Drop disallowed or unresolvable packet without tearing down or extending
				// the idle deadline of a multiplexed UoT tunnel.
				continue
			}
			// Record validated outbound peer IP before sending so replies from domain-allowlisted
			// hosts are accepted by loopOutput even when IP-only ACL checks hit `deny all`.
			s.recordAllowedPeerIP(targetAddr.IP)
		}

		if _, err = pc.WriteTo(payload, targetAddr); err != nil {
			if isConnect || isFatalUDPSocketError(err) {
				return
			}
			// Drop single packet on transient/address-family errors (e.g. IPv6 on IPv4-only VPS).
			continue
		}

		now := time.Now()
		s.lastActivity.Store(now.UnixNano())
		if s.idleTimeout > 0 {
			_ = pc.SetReadDeadline(now.Add(s.idleTimeout))
		}
	}
}

func (s *uotServerConn) loopOutput(pc net.PacketConn, isConnect bool, connectedAddr *net.UDPAddr) {
	defer s.Close()

	framePtr := uotReplyFramePool.Get().(*[]byte)
	defer uotReplyFramePool.Put(framePtr)
	frameBuf := *framePtr

	for {
		if s.idleTimeout > 0 {
			deadline := time.Unix(0, s.lastActivity.Load()).Add(s.idleTimeout)
			if !time.Now().Before(deadline) {
				return
			}
			_ = pc.SetReadDeadline(deadline)
		}

		n, addr, err := pc.ReadFrom(frameBuf[uotReplyHeadroom:])
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && s.idleTimeout > 0 {
				if time.Now().Before(time.Unix(0, s.lastActivity.Load()).Add(s.idleTimeout)) {
					continue
				}
			}
			return
		}
		if n > maxUoTPayloadSize {
			continue
		}

		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok || udpAddr == nil || udpAddr.IP == nil || udpAddr.Port <= 0 || udpAddr.Port > 65535 {
			continue
		}
		srcIP := canonicalIP(udpAddr.IP)

		if isConnect {
			// Enforce strict source verification in connected mode to prevent off-path/local
			// UDP response spoofing without extending idle deadline.
			if udpAddr.Port != connectedAddr.Port || !srcIP.Equal(connectedAddr.IP) {
				continue
			}
		} else {
			// Accept replies from previously validated outbound peers (supporting domain-only
			// allowlists) or IPs directly permitted by IP ACL, while still dropping special-use
			// and unsolicited ACL-denied source IPs without extending idle deadline.
			if srcIP.IsUnspecified() || srcIP.IsMulticast() || srcIP.Equal(net.IPv4bcast) {
				continue
			}
			if !s.isRecordedPeerIP(srcIP) && !s.handler.udpIPIsAllowed(srcIP) {
				continue
			}
		}

		s.lastActivity.Store(time.Now().UnixNano())

		var start int
		if isConnect {
			start = uotReplyHeadroom - 2
			binary.BigEndian.PutUint16(frameBuf[start:uotReplyHeadroom], uint16(n))
		} else if ip4 := srcIP.To4(); ip4 != nil {
			start = uotReplyHeadroom - (1 + net.IPv4len + 2 + 2)
			frameBuf[start] = uotAddrIPv4
			copy(frameBuf[start+1:start+5], ip4)
			binary.BigEndian.PutUint16(frameBuf[start+5:start+7], uint16(udpAddr.Port))
			binary.BigEndian.PutUint16(frameBuf[start+7:start+9], uint16(n))
		} else {
			ip16 := srcIP.To16()
			if ip16 == nil {
				continue
			}
			start = uotReplyHeadroom - (1 + net.IPv6len + 2 + 2)
			frameBuf[start] = uotAddrIPv6
			copy(frameBuf[start+1:start+17], ip16)
			binary.BigEndian.PutUint16(frameBuf[start+17:start+19], uint16(udpAddr.Port))
			binary.BigEndian.PutUint16(frameBuf[start+19:start+21], uint16(n))
		}

		if _, err := s.outputWriter.Write(frameBuf[start : uotReplyHeadroom+n]); err != nil {
			return
		}
	}
}

func (h Handler) udpIPIsAllowed(ip net.IP) bool {
	return h.hostIsAllowed("", ip)
}

func (h Handler) checkUDPTargetForHost(hostname string, udpAddr *net.UDPAddr) error {
	if udpAddr == nil || udpAddr.IP == nil {
		return errDisallowedUDPTarget
	}
	ip := canonicalIP(udpAddr.IP)
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return errDisallowedUDPTarget
	}
	if !h.portIsAllowed(strconv.Itoa(udpAddr.Port)) {
		return fmt.Errorf("forwardproxy: UDP port %d is not allowed", udpAddr.Port)
	}
	if !h.hostIsAllowed(hostname, ip) {
		return errDisallowedUDPTarget
	}
	return nil
}

func (h Handler) checkUDPTarget(udpAddr *net.UDPAddr) error {
	return h.checkUDPTargetForHost("", udpAddr)
}

func (h Handler) uotIdleTimeout() time.Duration {
	if h.UoTIdleTimeout > 0 {
		return time.Duration(h.UoTIdleTimeout)
	}
	return defaultUoTIdleTimeout
}

func (h Handler) dialUoT(ctx context.Context, version int, idleTimeout time.Duration) (net.Conn, error) {
	return h.dialUoTWithHooks(ctx, version, idleTimeout, nil, nil)
}

func (h Handler) dialUoTWithHooks(
	ctx context.Context,
	version int,
	idleTimeout time.Duration,
	listenPacket func(ctx context.Context) (net.PacketConn, error),
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error),
) (net.Conn, error) {
	if h.DisableUoT {
		return nil, errUoTDisabled
	}
	if h.upstream != nil {
		return nil, errUoTUpstreamUnsupported
	}
	if version != uot.Version && version != uot.LegacyVersion {
		return nil, fmt.Errorf("%w: %d", errUoTUnsupportedVersion, version)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	connCtx, cancel := context.WithCancel(ctx)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &uotServerConn{
		handler:      h,
		ctx:          connCtx,
		cancel:       cancel,
		version:      version,
		idleTimeout:  idleTimeout,
		listenPacket: listenPacket,
		lookupIPAddr: lookupIPAddr,
		inputReader:  inR,
		inputWriter:  inW,
		outputReader: outR,
		outputWriter: outW,
		headerDone:   make(chan struct{}),
	}
	s.lastActivity.Store(time.Now().UnixNano())
	// Watch for idle timeout even before the UDP socket is opened (e.g., if a client
	// opens a v2 stream and never sends the v2 request header).
	if idleTimeout > 0 {
		go func() {
			timer := time.NewTimer(idleTimeout)
			defer timer.Stop()
			select {
			case <-connCtx.Done():
				return
			case <-s.headerDone:
				return
			case <-timer.C:
				s.pcMu.Lock()
				opened := s.pc != nil
				s.pcMu.Unlock()
				if !opened {
					_ = s.Close()
				}
			}
		}()
	}
	go s.loopInput()
	return s, nil
}
