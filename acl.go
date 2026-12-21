package forwardproxy

import (
	"errors"
	"net"
	"strings"
)

var (
	defaultDenyCIDRStrings = []string{
		"0.0.0.0/8",          // RFC 1122 "this network" (routes to loopback on Linux)
		"10.0.0.0/8",         // RFC 1918 private
		"100.64.0.0/10",      // RFC 6598 CGNAT / Tailscale / Alibaba Cloud IMDS (100.100.100.200)
		"127.0.0.0/8",        // RFC 1122 IPv4 loopback
		"169.254.0.0/16",     // RFC 3927 link-local / cloud IMDS (169.254.169.254)
		"172.16.0.0/12",      // RFC 1918 private
		"192.168.0.0/16",     // RFC 1918 private
		"198.18.0.0/15",      // RFC 2544 benchmarking / FakeIP
		"224.0.0.0/4",        // RFC 5771 IPv4 multicast
		"240.0.0.0/4",        // RFC 1112 reserved
		"255.255.255.255/32", // Limited broadcast
		"::/128",             // RFC 4291 unspecified (routes to ::1 on Linux)
		"::1/128",            // RFC 4291 IPv6 loopback
		"64:ff9b::/96",       // RFC 6052 NAT64 well-known prefix
		"64:ff9b:1::/48",     // RFC 8215 NAT64 local-use
		"100::/64",           // RFC 6666 discard-only
		"fc00::/7",           // RFC 4193 IPv6 ULA (incl. AWS IPv6 IMDS fd00:ec2::254)
		"fe80::/10",          // RFC 4291 IPv6 link-local
		"fec0::/10",          // RFC 3879 deprecated site-local
		"ff00::/8",           // RFC 4291 IPv6 multicast
	}

	defaultDenyIPNets = mustParseCIDRs(defaultDenyCIDRStrings...)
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

func canonicalIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	return ip
}

func isDefaultDeniedIP(ip net.IP) bool {
	ip = canonicalIP(ip)
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() ||
		ip.Equal(net.IPv4bcast) {
		return true
	}
	for _, ipNet := range defaultDenyIPNets {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func normalizeACLDomain(domain string) string {
	return strings.Trim(strings.ToLower(domain), ".")
}

// ACLRule describes an ACL rule.
type ACLRule struct {
	Subjects []string `json:"subjects,omitempty"`
	Allow    bool     `json:"allow,omitempty"`
}

type aclDecision uint8

const (
	aclDecisionAllow = iota
	aclDecisionDeny
	aclDecisionNoMatch
)

type aclRule interface {
	tryMatch(ip net.IP, domain string) aclDecision
}

type aclIPRule struct {
	net   net.IPNet
	allow bool
}

func (a *aclIPRule) tryMatch(ip net.IP, domain string) aclDecision {
	ip = canonicalIP(ip)
	if ip == nil || !a.net.Contains(ip) {
		return aclDecisionNoMatch
	}
	if a.allow {
		return aclDecisionAllow
	}
	return aclDecisionDeny
}

type aclDomainRule struct {
	domain            string
	subdomainsAllowed bool
	allow             bool
}

func (a *aclDomainRule) tryMatch(ip net.IP, domain string) aclDecision {
	domain = normalizeACLDomain(domain)
	if domain == "" {
		return aclDecisionNoMatch
	}

	if domain == a.domain ||
		a.subdomainsAllowed && strings.HasSuffix(domain, "."+a.domain) {
		if a.allow {
			return aclDecisionAllow
		}
		return aclDecisionDeny
	}
	return aclDecisionNoMatch
}

type aclAllRule struct {
	allow bool
}

func (a *aclAllRule) tryMatch(ip net.IP, domain string) aclDecision {
	if a.allow {
		return aclDecisionAllow
	}
	return aclDecisionDeny
}

func newACLRule(ruleSubject string, allow bool) (aclRule, error) {
	if ruleSubject == "all" {
		return &aclAllRule{allow: allow}, nil
	}
	_, ipNet, err := net.ParseCIDR(ruleSubject)
	if err != nil {
		ip := net.ParseIP(ruleSubject)
		// support specifying just an IP
		if ip.To4() != nil {
			_, ipNet, err = net.ParseCIDR(ruleSubject + "/32")
		} else if ip.To16() != nil {
			_, ipNet, err = net.ParseCIDR(ruleSubject + "/128")
		}
	}
	if err == nil {
		return &aclIPRule{net: *ipNet, allow: allow}, nil
	}

	subdomainsAllowed := false
	if strings.HasPrefix(ruleSubject, `*.`) {
		subdomainsAllowed = true
		ruleSubject = ruleSubject[2:]
	}
	err = isValidDomainLite(ruleSubject)
	if err != nil {
		return nil, errors.New(ruleSubject + " could not be parsed as either IP, IP network, or domain: " + err.Error())
	}
	return &aclDomainRule{
		domain:            strings.ToLower(ruleSubject),
		subdomainsAllowed: subdomainsAllowed,
		allow:             allow,
	}, nil
}

// isValidDomainLite shamelessly rejects non-LDH names. returns nil if domains seems valid
func isValidDomainLite(domain string) error {
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || '0' <= c && c <= '9' ||
			c == '-' || c == '.' {
			continue
		}
		return errors.New("character " + string(c) + " is not allowed")
	}
	sections := strings.Split(domain, ".")
	for _, s := range sections {
		if len(s) == 0 {
			return errors.New("empty section between dots in domain name or trailing dot")
		}
		if len(s) > 63 {
			return errors.New("domain name section is too long")
		}
	}
	return nil
}
