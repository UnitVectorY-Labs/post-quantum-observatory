package domain

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

var reservedTLDs = map[string]bool{
	"localhost": true,
	"local":     true,
	"internal":  true,
	"intranet":  true,
	"corp":      true,
	"home":      true,
	"lan":       true,
	"arpa":      true,
	"example":   true,
	"invalid":   true,
	"test":      true,
	"onion":     true,
}

var reservedSecondLevel = map[string]bool{
	"example.com": true,
	"example.net": true,
	"example.org": true,
}

// NormalizeAndValidate parses a domain name or URL, strips scheme/path/port/trailing dot,
// lowercases it, and rejects IP literals and reserved/non-public hostnames.
func NormalizeAndValidate(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("domain is empty")
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid URL: %w", err)
		}
		s = u.Hostname()
	} else {
		// Strip leading //, path, query, fragment
		s = strings.TrimPrefix(s, "//")
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		// Strip optional port if not IPv6 bracketed
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}

	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" {
		return "", fmt.Errorf("domain is empty")
	}
	if len(s) > 253 {
		return "", fmt.Errorf("domain exceeds maximum length of 253 characters")
	}

	// Reject IP literals
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("IP addresses are not permitted")
	}

	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain must contain at least two labels")
	}

	tld := labels[len(labels)-1]
	if reservedTLDs[tld] {
		return "", fmt.Errorf("reserved top-level domain .%s is not permitted", tld)
	}
	if reservedSecondLevel[s] || reservedSecondLevel[ApexDomain(s)] {
		return "", fmt.Errorf("reserved domain %s is not permitted", s)
	}
	// Reject numeric-only TLD
	allDigits := true
	for _, r := range tld {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", fmt.Errorf("numeric TLD is not permitted")
	}

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid label length in domain %q", s)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("label %q cannot start or end with hyphen", label)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return "", fmt.Errorf("invalid character %q in domain %q", r, s)
			}
		}
	}

	return s, nil
}

// ApexDomain returns a best-effort registrable/apex domain for grouping purposes.
// It handles common two-part public suffixes (e.g., co.uk, com.au, gov.uk) without
// requiring an external PSL dependency.
func ApexDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if commonTwoPartSuffixes[lastTwo] && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return lastTwo
}

var commonTwoPartSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true, "me.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "gov.au": true, "edu.au": true,
	"co.jp": true, "or.jp": true, "ne.jp": true, "go.jp": true, "ac.jp": true,
	"com.br": true, "org.br": true, "gov.br": true, "net.br": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"co.in": true, "net.in": true, "org.in": true, "gov.in": true, "ac.in": true,
	"co.kr": true, "or.kr": true, "go.kr": true,
	"com.mx": true, "org.mx": true, "gob.mx": true,
	"com.tw": true, "org.tw": true, "gov.tw": true,
	"com.hk": true, "org.hk": true, "gov.hk": true,
	"com.sg": true, "org.sg": true, "gov.sg": true,
	"co.nz": true, "org.nz": true, "govt.nz": true,
	"co.za": true, "org.za": true, "gov.za": true,
	"com.tr": true, "org.tr": true, "gov.tr": true,
	"com.pl": true, "com.ua": true, "com.ar": true, "com.co": true,
	"com.my": true, "com.ph": true, "com.vn": true, "co.id": true, "co.th": true,
	"co.il": true, "com.sa": true, "com.eg": true, "com.ng": true,
}

// IsPublicIP returns true only if ip is a globally routable unicast address.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 and documentation/benchmark ranges
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
		// 0.0.0.0/8
		if ip4[0] == 0 {
			return false
		}
		// 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24
		if ip4[0] == 192 && ip4[1] == 0 && (ip4[2] == 0 || ip4[2] == 2) {
			return false
		}
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return false
		}
		if ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 {
			return false
		}
		if ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 {
			return false
		}
		// 240.0.0.0/4 reserved
		if ip4[0] >= 240 {
			return false
		}
	}
	return true
}
