package scanner

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Cipher suite probe categories for non-PQ and CNSA 2.0 transition tracking.
const (
	CipherCategoryCNSA2      = "cnsa2"
	CipherCategoryTLS13_256  = "tls13_256"
	CipherCategoryTLS13_128  = "tls13_128"
	CipherCategoryTLS12ECDHE = "tls12_ecdhe"
	CipherCategoryTLS12RSA   = "tls12_rsa"
)

// CipherSuiteProbe describes a TLS 1.3 cipher suite or TLS 1.2 cipher family to probe.
type CipherSuiteProbe struct {
	Name       string
	TLSVersion string
	Category   string
	SuiteID    uint16   // Single TLS 1.3 cipher suite ID
	SuiteIDs   []uint16 // TLS 1.2 cipher suite family IDs
}

// CipherProbeSuites is the canonical ordered list of cipher suites and legacy
// protocol families probed per domain to track non-PQ phase-out.
var CipherProbeSuites = []CipherSuiteProbe{
	{
		Name:       "TLS_AES_256_GCM_SHA384",
		TLSVersion: "TLS 1.3",
		Category:   CipherCategoryCNSA2,
		SuiteID:    tls.TLS_AES_256_GCM_SHA384,
	},
	{
		Name:       "TLS_CHACHA20_POLY1305_SHA256",
		TLSVersion: "TLS 1.3",
		Category:   CipherCategoryTLS13_256,
		SuiteID:    tls.TLS_CHACHA20_POLY1305_SHA256,
	},
	{
		Name:       "TLS_AES_128_GCM_SHA256",
		TLSVersion: "TLS 1.3",
		Category:   CipherCategoryTLS13_128,
		SuiteID:    tls.TLS_AES_128_GCM_SHA256,
	},
	{
		Name:       "TLS 1.2 (ECDHE)",
		TLSVersion: "TLS 1.2",
		Category:   CipherCategoryTLS12ECDHE,
		SuiteIDs: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		},
	},
	{
		Name:       "TLS 1.2 (Static RSA)",
		TLSVersion: "TLS 1.2",
		Category:   CipherCategoryTLS12RSA,
		SuiteIDs: []uint16{
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	},
}

// LookupCipherProbe returns the CipherSuiteProbe metadata for a canonical probe name.
func LookupCipherProbe(name string) (CipherSuiteProbe, bool) {
	for _, p := range CipherProbeSuites {
		if p.Name == name {
			return p, true
		}
	}
	return CipherSuiteProbe{}, false
}

// BaselineProvesCipher returns true when a baseline handshake already proved support
// for probeName, avoiding a redundant network connection.
func BaselineProvesCipher(tlsVersion, negotiatedCipher, probeName string) bool {
	if tlsVersion == "TLS 1.3" && negotiatedCipher == probeName {
		return true
	}
	if tlsVersion == "TLS 1.2" {
		if probeName == "TLS 1.2 (ECDHE)" && strings.HasPrefix(negotiatedCipher, "TLS_ECDHE_") {
			return true
		}
		if probeName == "TLS 1.2 (Static RSA)" && strings.HasPrefix(negotiatedCipher, "TLS_RSA_") {
			return true
		}
	}
	return false
}

// CipherProbeResult records the outcome of probing a single cipher suite or family.
type CipherProbeResult struct {
	CipherSuite  string
	TLSVersion   string
	Category     string
	Status       string
	Supported    bool
	ErrorMessage string
	DurationMs   int64
}

// ProbeCipherSuite opens a single connection to test whether host supports the
// given TLS 1.3 cipher suite or TLS 1.2 cipher family by sending a targeted
// ClientHello and inspecting the ServerHello response.
func (s *Scanner) ProbeCipherSuite(ctx context.Context, host string, probe CipherSuiteProbe) CipherProbeResult {
	start := time.Now()
	out := CipherProbeResult{
		CipherSuite: probe.Name,
		TLSVersion:  probe.TLSVersion,
		Category:    probe.Category,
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

	if probe.TLSVersion == "TLS 1.3" {
		supported, status, msg := probeTLS13CipherSuite(rawConn, host, probe.SuiteID)
		out.Supported = supported
		out.Status = status
		out.ErrorMessage = msg
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}

	supported, status, msg := probeTLS12CipherFamily(rawConn, host, probe.SuiteIDs, probe.Category == CipherCategoryTLS12ECDHE)
	out.Supported = supported
	out.Status = status
	out.ErrorMessage = msg
	out.DurationMs = time.Since(start).Milliseconds()
	return out
}

// probeTLS13CipherSuite sends a minimal RFC 8446 TLS 1.3 ClientHello offering
// exclusively suiteID and inspects the ServerHello response.
func probeTLS13CipherSuite(conn io.ReadWriter, host string, suiteID uint16) (bool, string, string) {
	ch, err := buildTLS13ClientHello(host, suiteID)
	if err != nil {
		return false, ProbeStatusError, truncateError(err.Error())
	}
	sh, status, msg := exchangeClientHello(conn, ch)
	if status != "" {
		return false, status, msg
	}
	if sh.isTLS13 && sh.suiteID == suiteID {
		return true, ProbeStatusSupported, ""
	}
	return false, ProbeStatusUnsupported, fmt.Sprintf("server selected suite 0x%04x (tls13=%v)", sh.suiteID, sh.isTLS13)
}

// probeTLS12CipherFamily sends a TLS 1.2 ClientHello offering exclusively suiteIDs
// and inspects the ServerHello response.
func probeTLS12CipherFamily(conn io.ReadWriter, host string, suiteIDs []uint16, includeECDHE bool) (bool, string, string) {
	ch, err := buildTLS12ClientHello(host, suiteIDs, includeECDHE)
	if err != nil {
		return false, ProbeStatusError, truncateError(err.Error())
	}
	sh, status, msg := exchangeClientHello(conn, ch)
	if status != "" {
		return false, status, msg
	}
	if !sh.isTLS13 && sh.legacyVersion == tls.VersionTLS12 && slices.Contains(suiteIDs, sh.suiteID) {
		return true, ProbeStatusSupported, ""
	}
	return false, ProbeStatusUnsupported, fmt.Sprintf("server selected version 0x%04x suite 0x%04x", sh.legacyVersion, sh.suiteID)
}

type serverHelloInfo struct {
	legacyVersion uint16
	suiteID       uint16
	isTLS13       bool
}

func exchangeClientHello(conn io.ReadWriter, ch []byte) (serverHelloInfo, string, string) {
	if _, err := conn.Write(ch); err != nil {
		if isTimeoutOrCancel(err) {
			return serverHelloInfo{}, ProbeStatusError, "TLS handshake timed out"
		}
		return serverHelloInfo{}, ProbeStatusUnsupported, truncateError(err.Error())
	}

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if isTimeoutOrCancel(err) {
			return serverHelloInfo{}, ProbeStatusError, "TLS handshake timed out"
		}
		return serverHelloInfo{}, ProbeStatusUnsupported, truncateError(err.Error())
	}

	recType := hdr[0]
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recType == 0x15 { // TLS Alert
		if recLen > 0 && recLen <= 64 {
			buf := make([]byte, recLen)
			_, _ = io.ReadFull(conn, buf)
			if len(buf) >= 2 {
				return serverHelloInfo{}, ProbeStatusUnsupported, fmt.Sprintf("TLS alert (level=%d, desc=%d)", buf[0], buf[1])
			}
		}
		return serverHelloInfo{}, ProbeStatusUnsupported, "TLS alert"
	}
	if recType != 0x16 || recLen < 4 || recLen > 16640 {
		return serverHelloInfo{}, ProbeStatusUnsupported, fmt.Sprintf("unexpected TLS record type 0x%02x", recType)
	}

	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		if isTimeoutOrCancel(err) {
			return serverHelloInfo{}, ProbeStatusError, "TLS handshake timed out"
		}
		return serverHelloInfo{}, ProbeStatusUnsupported, truncateError(err.Error())
	}

	sh, err := parseServerHello(body)
	if err != nil {
		return serverHelloInfo{}, ProbeStatusUnsupported, truncateError(err.Error())
	}
	return sh, "", ""
}

func buildTLS13ClientHello(host string, suiteID uint16) ([]byte, error) {
	var randomBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return nil, err
	}
	var sessionID [32]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return nil, err
	}
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pubBytes := privKey.PublicKey().Bytes()

	var exts []byte
	appendExt := func(extType uint16, payload []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], extType)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		exts = append(exts, hdr[:]...)
		exts = append(exts, payload...)
	}

	if host != "" {
		appendExt(0x0000, buildSNIExtension(host))
	}
	// supported_versions (0x002b): TLS 1.3 only (0x0304)
	appendExt(0x002b, []byte{0x02, 0x03, 0x04})

	// supported_groups (0x000a): PQ + classical groups
	groups := []uint16{
		uint16(tls.X25519MLKEM768),
		uint16(tls.SecP256r1MLKEM768),
		uint16(tls.SecP384r1MLKEM1024),
		uint16(tls.MLKEM1024),
		uint16(tls.X25519),
		uint16(tls.CurveP256),
		uint16(tls.CurveP384),
		uint16(tls.CurveP521),
	}
	appendExt(0x000a, encodeUint16List(groups))
	appendExt(0x000d, encodeUint16List(standardSigAlgs))

	// key_share (0x0033): X25519 public key (servers preferring another group reply with HRR, which still selects the cipher suite)
	ksEntryLen := 4 + len(pubBytes)
	ksPayload := make([]byte, 2+ksEntryLen)
	binary.BigEndian.PutUint16(ksPayload[0:2], uint16(ksEntryLen))
	binary.BigEndian.PutUint16(ksPayload[2:4], uint16(tls.X25519))
	binary.BigEndian.PutUint16(ksPayload[4:6], uint16(len(pubBytes)))
	copy(ksPayload[6:], pubBytes)
	appendExt(0x0033, ksPayload)

	// ALPN (0x0010): h2, http/1.1
	appendExt(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	var chBody []byte
	chBody = append(chBody, 0x03, 0x03) // legacy_version = TLS 1.2
	chBody = append(chBody, randomBytes[:]...)
	chBody = append(chBody, byte(len(sessionID)))
	chBody = append(chBody, sessionID[:]...)
	chBody = append(chBody, 0x00, 0x02, byte(suiteID>>8), byte(suiteID)) // single cipher suite
	chBody = append(chBody, 0x01, 0x00)                                  // legacy_compression_methods: null
	chBody = append(chBody, byte(len(exts)>>8), byte(len(exts)))
	chBody = append(chBody, exts...)

	return wrapClientHelloRecord(chBody), nil
}

func buildTLS12ClientHello(host string, suiteIDs []uint16, includeECDHE bool) ([]byte, error) {
	var randomBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return nil, err
	}

	var exts []byte
	appendExt := func(extType uint16, payload []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], extType)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		exts = append(exts, hdr[:]...)
		exts = append(exts, payload...)
	}

	if host != "" {
		appendExt(0x0000, buildSNIExtension(host))
	}
	if includeECDHE {
		groups := []uint16{
			uint16(tls.X25519),
			uint16(tls.CurveP256),
			uint16(tls.CurveP384),
			uint16(tls.CurveP521),
		}
		appendExt(0x000a, encodeUint16List(groups))
		// ec_point_formats (0x000b): uncompressed (0x00)
		appendExt(0x000b, []byte{0x01, 0x00})
	}
	appendExt(0x000d, encodeUint16List(standardSigAlgs))
	// ALPN (0x0010): h2, http/1.1
	appendExt(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	var chBody []byte
	chBody = append(chBody, 0x03, 0x03) // client_version = TLS 1.2
	chBody = append(chBody, randomBytes[:]...)
	chBody = append(chBody, 0x00) // empty session_id
	chBody = append(chBody, encodeUint16List(suiteIDs)...)
	chBody = append(chBody, 0x01, 0x00) // compression_methods: null
	chBody = append(chBody, byte(len(exts)>>8), byte(len(exts)))
	chBody = append(chBody, exts...)

	return wrapClientHelloRecord(chBody), nil
}

var standardSigAlgs = []uint16{
	0x0904, // mldsa44
	0x0905, // mldsa65
	0x0906, // mldsa87
	0x0403, // ecdsa_secp256r1_sha256
	0x0503, // ecdsa_secp384r1_sha384
	0x0603, // ecdsa_secp521r1_sha512
	0x0807, // ed25519
	0x0804, // rsa_pss_rsae_sha256
	0x0805, // rsa_pss_rsae_sha384
	0x0806, // rsa_pss_rsae_sha512
	0x0401, // rsa_pkcs1_sha256
	0x0501, // rsa_pkcs1_sha384
	0x0601, // rsa_pkcs1_sha512
}

func buildSNIExtension(host string) []byte {
	hostBytes := []byte(host)
	sni := make([]byte, 5+len(hostBytes))
	binary.BigEndian.PutUint16(sni[0:2], uint16(3+len(hostBytes)))
	sni[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sni[3:5], uint16(len(hostBytes)))
	copy(sni[5:], hostBytes)
	return sni
}

func encodeUint16List(vals []uint16) []byte {
	out := make([]byte, 2+2*len(vals))
	binary.BigEndian.PutUint16(out[0:2], uint16(2*len(vals)))
	for i, v := range vals {
		binary.BigEndian.PutUint16(out[2+2*i:], v)
	}
	return out
}

func wrapClientHelloRecord(chBody []byte) []byte {
	hsLen := len(chBody)
	hs := make([]byte, 4+hsLen)
	hs[0] = 0x01
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], chBody)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func parseServerHello(hs []byte) (serverHelloInfo, error) {
	if len(hs) < 4 || hs[0] != 0x02 {
		return serverHelloInfo{}, fmt.Errorf("expected ServerHello (0x02), got 0x%02x", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return serverHelloInfo{}, fmt.Errorf("truncated ServerHello")
	}
	p := hs[4 : 4+hsLen]
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(p) < 35 {
		return serverHelloInfo{}, fmt.Errorf("ServerHello too short")
	}
	info := serverHelloInfo{
		legacyVersion: binary.BigEndian.Uint16(p[0:2]),
	}
	sessLen := int(p[34])
	off := 35 + sessLen
	// cipher_suite (2) + compression_method (1)
	if len(p) < off+3 {
		return serverHelloInfo{}, fmt.Errorf("ServerHello missing cipher suite")
	}
	info.suiteID = binary.BigEndian.Uint16(p[off : off+2])
	off += 3

	if len(p) >= off+2 {
		extTotal := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2
		if off+extTotal <= len(p) {
			extBytes := p[off : off+extTotal]
			for len(extBytes) >= 4 {
				eType := binary.BigEndian.Uint16(extBytes[0:2])
				eLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
				extBytes = extBytes[4:]
				if eLen > len(extBytes) {
					break
				}
				if eType == 0x002b && eLen == 2 {
					ver := binary.BigEndian.Uint16(extBytes[0:2])
					if ver == tls.VersionTLS13 {
						info.isTLS13 = true
					}
				}
				extBytes = extBytes[eLen:]
			}
		}
	}
	return info, nil
}
