package scanner

import (
	"strconv"
	"strings"
)

// NIST / USG Dec 30, 2026 cryptographic algorithm transition tiers
// (per the Dec 30, 2026 USG Follow-Up Joint Statement and NIST SP 800-131A Rev. 3
// transition schedule at csrc.nist.gov/projects/crypto-transitions).
const (
	// NISTStatusPQApproved indicates a NIST-approved post-quantum algorithm
	// (ML-KEM, ML-DSA, SLH-DSA) or an approved hybrid/composite key exchange
	// combining a classical group with ML-KEM.
	NISTStatusPQApproved = "pq_approved"

	// NISTStatusInterim2028 indicates a classical algorithm remaining acceptable
	// as an interim step through December 31, 2028 (deprecated Jan 1, 2029 –
	// Dec 31, 2032; disallowed Jan 1, 2033): P-384, P-521, Ed448, RSA >= 2048.
	NISTStatusInterim2028 = "interim_2028"

	// NISTStatusDeprecated2027 indicates an elliptic-curve algorithm with
	// subgroup order < 384 bits (e.g., P-256, P-224, X25519, Ed25519) that is
	// deprecated immediately and disallowed after December 31, 2027 for
	// standalone key establishment or signing.
	NISTStatusDeprecated2027 = "deprecated_2027"

	// NISTStatusDisallowed indicates a legacy algorithm disallowed immediately
	// (e.g., DSA, RSA < 2048, ECDSA-P192, SHA-1/MD5 signatures, TLS 1.2 Static
	// RSA key transport, TLS 1.0/1.1).
	NISTStatusDisallowed = "disallowed"

	// NISTStatusUnknown indicates an unrecognized or unclassified algorithm.
	NISTStatusUnknown = "unknown"
)

// ClassifyKexNISTStatus classifies a TLS key exchange group under the
// Dec 30, 2026 USG Joint Statement and NIST transition schedule.
// Hybrid PQ groups such as X25519MLKEM768 and SecP256r1MLKEM768 remain
// approved because ML-KEM provides an approved post-quantum component.
func ClassifyKexNISTStatus(alg, pqClass string) string {
	switch pqClass {
	case PQClassPurePQ, PQClassHybridPQ:
		return NISTStatusPQApproved
	case PQClassLegacy:
		return NISTStatusDisallowed
	}

	switch alg {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
		"ML-KEM-1024", "ML-KEM-768", "ML-KEM-512", "X25519Kyber768Draft00":
		return NISTStatusPQApproved
	case "P-384", "P-521":
		return NISTStatusInterim2028
	case "X25519", "P-256", "P-224":
		return NISTStatusDeprecated2027
	case "None (RSA/Static)":
		return NISTStatusDisallowed
	default:
		upper := strings.ToUpper(alg)
		if strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "KYBER") {
			return NISTStatusPQApproved
		}
		return NISTStatusUnknown
	}
}

// ClassifyCertKeyNISTStatus classifies an X.509 certificate public key algorithm
// under the Dec 30, 2026 USG Joint Statement and NIST transition schedule.
func ClassifyCertKeyNISTStatus(keyAlg string, keyBits int, isPQKey bool) string {
	if isPQKey {
		return NISTStatusPQApproved
	}
	if keyAlg == "" {
		return NISTStatusUnknown
	}
	upper := strings.ToUpper(keyAlg)
	if strings.HasPrefix(upper, "ML-DSA") || strings.HasPrefix(upper, "SLH-DSA") {
		return NISTStatusPQApproved
	}

	switch keyAlg {
	case "ECDSA-P384", "ECDSA-P521", "Ed448":
		return NISTStatusInterim2028
	case "ECDSA-P256", "ECDSA-P224", "Ed25519":
		return NISTStatusDeprecated2027
	case "ECDSA-P192":
		return NISTStatusDisallowed
	}

	if strings.HasPrefix(upper, "DSA") {
		return NISTStatusDisallowed
	}
	if strings.HasPrefix(upper, "RSA-") {
		bits := keyBits
		if bits <= 0 {
			if parsed, err := strconv.Atoi(strings.TrimPrefix(upper, "RSA-")); err == nil {
				bits = parsed
			}
		}
		if bits >= 2048 {
			return NISTStatusInterim2028
		}
		if bits > 0 {
			return NISTStatusDisallowed
		}
	}
	if strings.HasPrefix(upper, "ECDSA-P") {
		bits := keyBits
		if bits <= 0 {
			if parsed, err := strconv.Atoi(strings.TrimPrefix(upper, "ECDSA-P")); err == nil {
				bits = parsed
			}
		}
		switch {
		case bits >= 384:
			return NISTStatusInterim2028
		case bits >= 224:
			return NISTStatusDeprecated2027
		case bits > 0:
			return NISTStatusDisallowed
		}
	}
	return NISTStatusUnknown
}

// ClassifyCertSigNISTStatus classifies an X.509 certificate signature algorithm
// under the Dec 30, 2026 USG Joint Statement and NIST transition schedule.
// For ECDSA signatures where the hash name alone does not identify the curve
// bit length, combine with ClassifyCertKeyNISTStatus via ClassifyCertNISTStatus.
func ClassifyCertSigNISTStatus(sigAlg string, isPQSig bool) string {
	if isPQSig {
		return NISTStatusPQApproved
	}
	if sigAlg == "" {
		return NISTStatusUnknown
	}
	upper := strings.ToUpper(sigAlg)
	if strings.HasPrefix(upper, "ML-DSA") || strings.HasPrefix(upper, "SLH-DSA") {
		return NISTStatusPQApproved
	}
	if strings.HasPrefix(upper, "DSA") ||
		strings.Contains(upper, "SHA1") ||
		strings.Contains(upper, "MD5") ||
		strings.Contains(upper, "MD2") {
		return NISTStatusDisallowed
	}
	switch sigAlg {
	case "Ed25519":
		return NISTStatusDeprecated2027
	case "Ed448",
		"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"RSA-SHA256", "RSA-SHA384", "RSA-SHA512",
		"RSA-PSS-SHA256", "RSA-PSS-SHA384", "RSA-PSS-SHA512":
		return NISTStatusInterim2028
	default:
		return NISTStatusUnknown
	}
}

// ClassifyCertNISTStatus returns the stricter NIST transition status between a
// certificate's public key and signature algorithm.
func ClassifyCertNISTStatus(keyAlg string, keyBits int, isPQKey bool, sigAlg string, isPQSig bool) string {
	keySt := ClassifyCertKeyNISTStatus(keyAlg, keyBits, isPQKey)
	sigSt := ClassifyCertSigNISTStatus(sigAlg, isPQSig)
	return stricterNISTStatus(keySt, sigSt)
}

// ClassifyTLSVersionNISTStatus classifies a negotiated TLS protocol version.
func ClassifyTLSVersionNISTStatus(tlsVersion string) string {
	switch tlsVersion {
	case "TLS 1.3":
		return NISTStatusPQApproved
	case "TLS 1.2":
		return NISTStatusInterim2028
	case "TLS 1.0", "TLS 1.1":
		return NISTStatusDisallowed
	default:
		return NISTStatusUnknown
	}
}

func nistStatusSeverity(st string) int {
	switch st {
	case NISTStatusDisallowed:
		return 4
	case NISTStatusDeprecated2027:
		return 3
	case NISTStatusInterim2028:
		return 2
	case NISTStatusPQApproved:
		return 1
	default:
		return 0
	}
}

func stricterNISTStatus(a, b string) string {
	if a == NISTStatusUnknown {
		return b
	}
	if b == NISTStatusUnknown {
		return a
	}
	if nistStatusSeverity(a) >= nistStatusSeverity(b) {
		return a
	}
	return b
}
