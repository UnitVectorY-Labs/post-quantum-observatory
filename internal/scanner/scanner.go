package scanner

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
)

// Scan statuses
const (
	StatusOK             = "ok"
	StatusDNSNXDomain    = "dns_nxdomain"
	StatusDNSError       = "dns_error"
	StatusConnectRefused = "connect_refused"
	StatusConnectTimeout = "connect_timeout"
	StatusTLSError       = "tls_error"
	StatusBlocked        = "blocked"
	StatusOtherError     = "other_error"
)

// Post-quantum classifications
const (
	PQClassPurePQ    = "pure_pq"
	PQClassHybridPQ  = "hybrid_pq"
	PQClassClassical = "classical"
	PQClassLegacy    = "legacy"
	PQClassPartialPQ = "partial_pq"
	PQClassUnknown   = "unknown"
)

// Individual PQ key exchange probe statuses
const (
	ProbeStatusPending     = "pending"
	ProbeStatusSupported   = "supported"
	ProbeStatusUnsupported = "unsupported"
	ProbeStatusError       = "error"
)

// KexAlgorithm describes a single post-quantum key exchange group to probe.
type KexAlgorithm struct {
	Name    string
	CurveID tls.CurveID
	PQClass string
}

// PQProbeAlgorithms is the canonical ordered list of post-quantum key exchange
// algorithms supported by Go's crypto/tls that we actively probe per domain.
var PQProbeAlgorithms = []KexAlgorithm{
	{Name: "X25519MLKEM768", CurveID: tls.X25519MLKEM768, PQClass: PQClassHybridPQ},
	{Name: "SecP256r1MLKEM768", CurveID: tls.SecP256r1MLKEM768, PQClass: PQClassHybridPQ},
	{Name: "SecP384r1MLKEM1024", CurveID: tls.SecP384r1MLKEM1024, PQClass: PQClassHybridPQ},
	{Name: "ML-KEM-1024", CurveID: tls.MLKEM1024, PQClass: PQClassPurePQ},
}

// ClassicalProbeAlgorithms is the canonical ordered list of classical (non-PQ)
// elliptic-curve key exchange groups probed per domain to track classical phase-out.
var ClassicalProbeAlgorithms = []KexAlgorithm{
	{Name: "X25519", CurveID: tls.X25519, PQClass: PQClassClassical},
	{Name: "P-256", CurveID: tls.CurveP256, PQClass: PQClassClassical},
	{Name: "P-384", CurveID: tls.CurveP384, PQClass: PQClassClassical},
	{Name: "P-521", CurveID: tls.CurveP521, PQClass: PQClassClassical},
}

// LookupPQAlgorithm returns the KexAlgorithm metadata for a canonical PQ algorithm name.
func LookupPQAlgorithm(name string) (KexAlgorithm, bool) {
	for _, alg := range PQProbeAlgorithms {
		if alg.Name == name {
			return alg, true
		}
	}
	return KexAlgorithm{}, false
}

// LookupKexAlgorithm returns the KexAlgorithm metadata for any probed PQ or classical KEX algorithm.
func LookupKexAlgorithm(name string) (KexAlgorithm, bool) {
	if alg, ok := LookupPQAlgorithm(name); ok {
		return alg, true
	}
	for _, alg := range ClassicalProbeAlgorithms {
		if alg.Name == name {
			return alg, true
		}
	}
	return KexAlgorithm{}, false
}

// KexProbeResult records the outcome of probing a single PQ key exchange algorithm.
type KexProbeResult struct {
	Algorithm         string
	PQClass           string
	Status            string
	Supported         bool
	HelloRetryRequest bool
	ErrorMessage      string
	DurationMs        int64
}

// CertInfo holds compact, deduplicated certificate metadata (no raw DER stored).
type CertInfo struct {
	CertHash      []byte
	SubjectCN     string
	IssuerCN      string
	IssuerOrg     string
	PublicKeyAlg  string
	PublicKeyBits int
	SignatureAlg  string
	IsPQKey       bool
	IsPQSig       bool
	SANCount      int
	NotBefore     time.Time
	NotAfter      time.Time
}

// Result holds the complete outcome of a TLS post-quantum scan for a host.
type Result struct {
	RequestedHost     string
	EffectiveHost     string
	UsedWWFallback    bool
	Status            string
	ErrorMessage      string
	TLSVersion        string
	CipherSuite       string
	KeyExchange       string
	KexPQClass        string
	LeafSigAlg        string
	LeafKeyAlg        string
	LeafKeyBits       int
	ChainSigPQClass   string
	HelloRetryRequest bool
	ALPN              string
	ChainHash          []byte
	Certificates       []CertInfo
	KexProbes          []KexProbeResult
	ClassicalKexProbes []KexProbeResult
	CipherProbes       []CipherProbeResult
	DurationMs         int64
}

// Scanner performs TLS handshakes with post-quantum key exchange preferences.
type Scanner struct {
	Timeout  time.Duration
	Resolver *net.Resolver
	// dialOverride is an optional test hook to dial an in-process TLS server without live network calls.
	dialOverride func(ctx context.Context, host string) (net.Conn, error)
}

// New creates a Scanner with sensible defaults.
func New(timeout time.Duration) *Scanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Scanner{
		Timeout:  timeout,
		Resolver: net.DefaultResolver,
	}
}

// PreferredCurves puts post-quantum KEMs first, followed by modern classical curves.
var PreferredCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// Scan inspects host on port 443. If tryWWFallback is true and host does not start
// with "www.", a failed apex probe automatically retries "www." + host.
func (s *Scanner) Scan(ctx context.Context, host string, tryWWFallback bool) *Result {
	start := time.Now()
	res := s.scanSingle(ctx, host)
	res.RequestedHost = host

	if res.Status != StatusOK && tryWWFallback && !strings.HasPrefix(host, "www.") {
		wwwHost := "www." + host
		wwwRes := s.scanSingle(ctx, wwwHost)
		if wwwRes.Status == StatusOK {
			wwwRes.RequestedHost = host
			wwwRes.EffectiveHost = wwwHost
			wwwRes.UsedWWFallback = true
			wwwRes.DurationMs = time.Since(start).Milliseconds()
			return wwwRes
		}
	}

	res.EffectiveHost = host
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// ScanWithProbes performs a baseline scan and then probes every remaining
// post-quantum key exchange algorithm, classical key exchange algorithm, and
// cipher suite family individually, pausing probeDelay between connections.
// Used for on-demand inspections and CLI scans.
func (s *Scanner) ScanWithProbes(ctx context.Context, host string, tryWWFallback bool, probeDelay time.Duration) *Result {
	start := time.Now()
	res := s.Scan(ctx, host, tryWWFallback)
	if res.Status != StatusOK {
		return res
	}

	waitDelay := func() bool {
		if probeDelay <= 0 {
			return true
		}
		t := time.NewTimer(probeDelay)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	// 1. Post-quantum key exchange probes (TLS 1.3 required)
	res.KexProbes = make([]KexProbeResult, 0, len(PQProbeAlgorithms))
	if res.TLSVersion != "TLS 1.3" {
		reason := fmt.Sprintf("server negotiated %s (TLS 1.3 required for PQ KEMs)", res.TLSVersion)
		for _, alg := range PQProbeAlgorithms {
			res.KexProbes = append(res.KexProbes, KexProbeResult{
				Algorithm:    alg.Name,
				PQClass:      alg.PQClass,
				Status:       ProbeStatusUnsupported,
				Supported:    false,
				ErrorMessage: reason,
			})
		}
	} else {
		for _, alg := range PQProbeAlgorithms {
			if alg.Name == res.KeyExchange {
				res.KexProbes = append(res.KexProbes, KexProbeResult{
					Algorithm:         alg.Name,
					PQClass:           alg.PQClass,
					Status:            ProbeStatusSupported,
					Supported:         true,
					HelloRetryRequest: res.HelloRetryRequest,
				})
				continue
			}
			if !waitDelay() {
				res.KexProbes = append(res.KexProbes, KexProbeResult{
					Algorithm:    alg.Name,
					PQClass:      alg.PQClass,
					Status:       ProbeStatusError,
					ErrorMessage: "scan cancelled",
				})
				continue
			}
			res.KexProbes = append(res.KexProbes, s.ProbeKex(ctx, res.EffectiveHost, alg))
		}
	}

	// 2. Classical (non-PQ) key exchange probes (TLS 1.2 / 1.3)
	res.ClassicalKexProbes = make([]KexProbeResult, 0, len(ClassicalProbeAlgorithms))
	for _, alg := range ClassicalProbeAlgorithms {
		if alg.Name == res.KeyExchange {
			res.ClassicalKexProbes = append(res.ClassicalKexProbes, KexProbeResult{
				Algorithm:         alg.Name,
				PQClass:           alg.PQClass,
				Status:            ProbeStatusSupported,
				Supported:         true,
				HelloRetryRequest: res.HelloRetryRequest,
			})
			continue
		}
		if !waitDelay() {
			res.ClassicalKexProbes = append(res.ClassicalKexProbes, KexProbeResult{
				Algorithm:    alg.Name,
				PQClass:      alg.PQClass,
				Status:       ProbeStatusError,
				ErrorMessage: "scan cancelled",
			})
			continue
		}
		res.ClassicalKexProbes = append(res.ClassicalKexProbes, s.ProbeKex(ctx, res.EffectiveHost, alg))
	}

	// 3. Cipher suite & legacy protocol probes
	res.CipherProbes = make([]CipherProbeResult, 0, len(CipherProbeSuites))
	for _, cp := range CipherProbeSuites {
		if BaselineProvesCipher(res.TLSVersion, res.CipherSuite, cp.Name) {
			res.CipherProbes = append(res.CipherProbes, CipherProbeResult{
				CipherSuite: cp.Name,
				TLSVersion:  cp.TLSVersion,
				Category:    cp.Category,
				Status:      ProbeStatusSupported,
				Supported:   true,
			})
			continue
		}
		if cp.TLSVersion == "TLS 1.3" && res.TLSVersion != "TLS 1.3" {
			res.CipherProbes = append(res.CipherProbes, CipherProbeResult{
				CipherSuite:  cp.Name,
				TLSVersion:   cp.TLSVersion,
				Category:     cp.Category,
				Status:       ProbeStatusUnsupported,
				Supported:    false,
				ErrorMessage: fmt.Sprintf("server negotiated %s (TLS 1.3 not supported)", res.TLSVersion),
			})
			continue
		}
		if !waitDelay() {
			res.CipherProbes = append(res.CipherProbes, CipherProbeResult{
				CipherSuite:  cp.Name,
				TLSVersion:   cp.TLSVersion,
				Category:     cp.Category,
				Status:       ProbeStatusError,
				ErrorMessage: "scan cancelled",
			})
			continue
		}
		res.CipherProbes = append(res.CipherProbes, s.ProbeCipherSuite(ctx, res.EffectiveHost, cp))
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// ProbeKex opens a single TLS connection offering exclusively alg.CurveID
// to test whether host supports that specific key exchange group.
func (s *Scanner) ProbeKex(ctx context.Context, host string, alg KexAlgorithm) KexProbeResult {
	start := time.Now()
	out := KexProbeResult{
		Algorithm: alg.Name,
		PQClass:   alg.PQClass,
	}

	scanCtx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	rawConn, _, errMsg, err := s.dialHost(scanCtx, host)
	if err != nil {
		out.Status = ProbeStatusError
		out.ErrorMessage = errMsg
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	defer rawConn.Close()

	if dl, ok := scanCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	minVer := uint16(tls.VersionTLS13)
	if alg.PQClass == PQClassClassical {
		minVer = tls.VersionTLS12
	}

	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         minVer,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{alg.CurveID},
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(scanCtx); err != nil {
		if isTimeoutOrCancel(err) {
			out.Status = ProbeStatusError
			out.ErrorMessage = "TLS handshake timed out"
		} else {
			out.Status = ProbeStatusUnsupported
			out.Supported = false
			out.ErrorMessage = truncateError(err.Error())
		}
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if state.CurveID == alg.CurveID {
		out.Status = ProbeStatusSupported
		out.Supported = true
		out.HelloRetryRequest = state.HelloRetryRequest
	} else {
		out.Status = ProbeStatusUnsupported
		out.Supported = false
		out.ErrorMessage = fmt.Sprintf("server negotiated unexpected group %s", state.CurveID.String())
	}
	out.DurationMs = time.Since(start).Milliseconds()
	return out
}

func (s *Scanner) dialHost(scanCtx context.Context, host string) (net.Conn, string, string, error) {
	if s.dialOverride != nil {
		conn, err := s.dialOverride(scanCtx, host)
		if err != nil {
			st, msg := classifyError(err, false)
			return nil, st, msg, err
		}
		return conn, StatusOK, "", nil
	}

	// Resolve DNS and enforce SSRF protection (public IPs only)
	ips, err := s.Resolver.LookupIPAddr(scanCtx, host)
	if err != nil {
		st, msg := classifyError(err, true)
		return nil, st, msg, err
	}
	var targetIP net.IP
	for _, ipa := range ips {
		if domain.IsPublicIP(ipa.IP) {
			targetIP = ipa.IP
			break
		}
	}
	if targetIP == nil {
		return nil, StatusBlocked, "resolved to non-public IP address", errors.New("non-public IP")
	}

	dialer := &net.Dialer{Timeout: s.Timeout}
	addr := net.JoinHostPort(targetIP.String(), "443")
	rawConn, err := dialer.DialContext(scanCtx, "tcp", addr)
	if err != nil {
		st, msg := classifyError(err, false)
		return nil, st, msg, err
	}
	return rawConn, StatusOK, "", nil
}

func isTimeoutOrCancel(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (s *Scanner) scanSingle(ctx context.Context, host string) *Result {
	res := &Result{
		RequestedHost: host,
		EffectiveHost: host,
	}

	scanCtx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	rawConn, status, errMsg, err := s.dialHost(scanCtx, host)
	if err != nil {
		res.Status = status
		res.ErrorMessage = errMsg
		return res
	}
	defer rawConn.Close()

	if dl, ok := scanCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // We are surveying crypto algorithms, including expired/self-signed certs
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   PreferredCurves,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(scanCtx); err != nil {
		res.Status, res.ErrorMessage = classifyTLSError(err)
		return res
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	res.Status = StatusOK
	res.TLSVersion = formatTLSVersion(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.KeyExchange, res.KexPQClass = ClassifyCurveID(state.CurveID)
	res.HelloRetryRequest = state.HelloRetryRequest
	res.ALPN = state.NegotiatedProtocol

	if len(state.PeerCertificates) > 0 {
		chainHasher := sha256.New()
		certs := make([]CertInfo, 0, len(state.PeerCertificates))
		pqSigCount := 0
		for _, cert := range state.PeerCertificates {
			ci := ExtractCertInfo(cert)
			certs = append(certs, ci)
			chainHasher.Write(ci.CertHash)
			if ci.IsPQSig {
				pqSigCount++
			}
		}
		res.Certificates = certs
		res.ChainHash = chainHasher.Sum(nil)
		res.LeafSigAlg = certs[0].SignatureAlg
		res.LeafKeyAlg = certs[0].PublicKeyAlg
		res.LeafKeyBits = certs[0].PublicKeyBits

		switch {
		case pqSigCount == len(certs):
			res.ChainSigPQClass = PQClassPurePQ
		case pqSigCount > 0:
			res.ChainSigPQClass = PQClassPartialPQ
		default:
			res.ChainSigPQClass = PQClassClassical
		}
	} else {
		res.ChainSigPQClass = PQClassUnknown
	}

	return res
}

// ClassifyCurveID returns a human-readable key exchange name and PQ classification.
func ClassifyCurveID(id tls.CurveID) (string, string) {
	switch id {
	case 0:
		return "None (RSA/Static)", PQClassLegacy
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", PQClassHybridPQ
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", PQClassHybridPQ
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", PQClassHybridPQ
	case tls.MLKEM1024:
		return "ML-KEM-1024", PQClassPurePQ
	case tls.CurveID(0x0200): // ML-KEM-512 IANA
		return "ML-KEM-512", PQClassPurePQ
	case tls.CurveID(0x0201): // ML-KEM-768 IANA
		return "ML-KEM-768", PQClassPurePQ
	case tls.CurveID(0x6399): // X25519Kyber768Draft00
		return "X25519Kyber768Draft00", PQClassHybridPQ
	case tls.X25519:
		return "X25519", PQClassClassical
	case tls.CurveP256:
		return "P-256", PQClassClassical
	case tls.CurveP384:
		return "P-384", PQClassClassical
	case tls.CurveP521:
		return "P-521", PQClassClassical
	default:
		name := id.String()
		if strings.Contains(strings.ToUpper(name), "MLKEM") || strings.Contains(strings.ToUpper(name), "KYBER") {
			return name, PQClassHybridPQ
		}
		return fmt.Sprintf("Group(0x%04x)", uint16(id)), PQClassUnknown
	}
}

// ExtractCertInfo extracts compact metadata and PQ classifications from an x509 certificate.
func ExtractCertInfo(cert *x509.Certificate) CertInfo {
	h := sha256.Sum256(cert.Raw)
	sigAlg, isPQSig := ClassifySignatureAlgorithm(cert)
	keyAlg, keyBits, isPQKey := ClassifyPublicKey(cert)

	issuerOrg := ""
	if len(cert.Issuer.Organization) > 0 {
		issuerOrg = cert.Issuer.Organization[0]
	}

	return CertInfo{
		CertHash:      h[:],
		SubjectCN:     cert.Subject.CommonName,
		IssuerCN:      cert.Issuer.CommonName,
		IssuerOrg:     issuerOrg,
		PublicKeyAlg:  keyAlg,
		PublicKeyBits: keyBits,
		SignatureAlg:  sigAlg,
		IsPQKey:       isPQKey,
		IsPQSig:       isPQSig,
		SANCount:      len(cert.DNSNames) + len(cert.IPAddresses),
		NotBefore:     cert.NotBefore.UTC(),
		NotAfter:      cert.NotAfter.UTC(),
	}
}

// NIST Post-Quantum Signature OIDs for fallback detection
var pqSignatureOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// ClassifySignatureAlgorithm returns a normalized signature algorithm name and whether it is PQ.
func ClassifySignatureAlgorithm(cert *x509.Certificate) (string, bool) {
	switch cert.SignatureAlgorithm {
	case x509.MLDSA44:
		return "ML-DSA-44", true
	case x509.MLDSA65:
		return "ML-DSA-65", true
	case x509.MLDSA87:
		return "ML-DSA-87", true
	case x509.PureEd25519:
		return "Ed25519", false
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256", false
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384", false
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512", false
	case x509.SHA256WithRSA:
		return "RSA-SHA256", false
	case x509.SHA384WithRSA:
		return "RSA-SHA384", false
	case x509.SHA512WithRSA:
		return "RSA-SHA512", false
	case x509.SHA256WithRSAPSS:
		return "RSA-PSS-SHA256", false
	case x509.SHA384WithRSAPSS:
		return "RSA-PSS-SHA384", false
	case x509.SHA512WithRSAPSS:
		return "RSA-PSS-SHA512", false
	case x509.SHA1WithRSA:
		return "RSA-SHA1", false
	case x509.ECDSAWithSHA1:
		return "ECDSA-SHA1", false
	case x509.DSAWithSHA1:
		return "DSA-SHA1", false
	case x509.DSAWithSHA256:
		return "DSA-SHA256", false
	case x509.MD5WithRSA:
		return "MD5-RSA", false
	case x509.MD2WithRSA:
		return "MD2-RSA", false
	case x509.UnknownSignatureAlgorithm:
		if oid := extractSigOID(cert.Raw); oid != "" {
			if name, ok := pqSignatureOIDs[oid]; ok {
				return name, true
			}
			return "OID(" + oid + ")", false
		}
		return "Unknown", false
	default:
		return cert.SignatureAlgorithm.String(), false
	}
}

// ClassifyPublicKey returns the normalized public key algorithm name, bit size, and PQ flag.
func ClassifyPublicKey(cert *x509.Certificate) (string, int, bool) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		return fmt.Sprintf("RSA-%d", bits), bits, false
	case *ecdsa.PublicKey:
		bits := pub.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA-P%d", bits), bits, false
	case ed25519.PublicKey:
		return "Ed25519", 256, false
	case *dsa.PublicKey:
		bits := 0
		if pub.P != nil {
			bits = pub.P.BitLen()
		}
		if bits > 0 {
			return fmt.Sprintf("DSA-%d", bits), bits, false
		}
		return "DSA", 0, false
	default:
		// Check SPKI OID for PQ keys (ML-DSA, SLH-DSA, etc.)
		if oid := extractSPKIOID(cert.RawSubjectPublicKeyInfo); oid != "" {
			if name, ok := pqSignatureOIDs[oid]; ok {
				return name, 0, true
			}
			return "OID(" + oid + ")", 0, false
		}
		alg := cert.PublicKeyAlgorithm.String()
		if alg == "" || alg == "0" {
			return "Unknown", 0, false
		}
		return alg, 0, strings.Contains(strings.ToUpper(alg), "MLDSA") || strings.Contains(strings.ToUpper(alg), "SLHDSA")
	}
}

func extractSigOID(rawCert []byte) string {
	var cert struct {
		TBSCertificate asn1.RawValue
		SignatureAlg   struct {
			Algorithm asn1.ObjectIdentifier
		}
	}
	if _, err := asn1.Unmarshal(rawCert, &cert); err == nil && len(cert.SignatureAlg.Algorithm) > 0 {
		return cert.SignatureAlg.Algorithm.String()
	}
	return ""
}

func extractSPKIOID(rawSPKI []byte) string {
	var spki struct {
		Algorithm struct {
			Algorithm asn1.ObjectIdentifier
		}
	}
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err == nil && len(spki.Algorithm.Algorithm) > 0 {
		return spki.Algorithm.Algorithm.String()
	}
	return ""
}

func formatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func classifyError(err error, isDNS bool) (string, string) {
	msg := err.Error()
	if isDNS {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			if dnsErr.IsNotFound {
				return StatusDNSNXDomain, "domain does not resolve (NXDOMAIN)"
			}
			if dnsErr.IsTimeout {
				return StatusDNSError, "DNS lookup timed out"
			}
			return StatusDNSError, truncateError(dnsErr.Error())
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return StatusDNSError, "DNS lookup timed out"
		}
		return StatusDNSError, truncateError(msg)
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return StatusConnectTimeout, "TCP connection timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StatusConnectTimeout, "TCP connection timed out"
	}
	if strings.Contains(strings.ToLower(msg), "connection refused") {
		return StatusConnectRefused, "TCP port 443 connection refused"
	}
	return StatusOtherError, truncateError(msg)
}

func classifyTLSError(err error) (string, string) {
	if errors.Is(err, context.DeadlineExceeded) {
		return StatusConnectTimeout, "TLS handshake timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StatusConnectTimeout, "TLS handshake timed out"
	}
	return StatusTLSError, truncateError(err.Error())
}

func truncateError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}
