package scanner

import "testing"

func TestClassifyKexNISTStatus(t *testing.T) {
	tests := []struct {
		alg     string
		pqClass string
		want    string
	}{
		{"X25519MLKEM768", PQClassHybridPQ, NISTStatusPQApproved},
		{"SecP256r1MLKEM768", PQClassHybridPQ, NISTStatusPQApproved},
		{"SecP384r1MLKEM1024", PQClassHybridPQ, NISTStatusPQApproved},
		{"ML-KEM-1024", PQClassPurePQ, NISTStatusPQApproved},
		{"P-384", PQClassClassical, NISTStatusInterim2028},
		{"P-521", PQClassClassical, NISTStatusInterim2028},
		{"X25519", PQClassClassical, NISTStatusDeprecated2027},
		{"P-256", PQClassClassical, NISTStatusDeprecated2027},
		{"P-224", PQClassClassical, NISTStatusDeprecated2027},
		{"None (RSA/Static)", PQClassLegacy, NISTStatusDisallowed},
		{"Group(0x9999)", PQClassUnknown, NISTStatusUnknown},
	}

	for _, tc := range tests {
		got := ClassifyKexNISTStatus(tc.alg, tc.pqClass)
		if got != tc.want {
			t.Errorf("ClassifyKexNISTStatus(%q, %q) = %q, want %q", tc.alg, tc.pqClass, got, tc.want)
		}
	}
}

func TestClassifyCertKeyNISTStatus(t *testing.T) {
	tests := []struct {
		alg   string
		bits  int
		isPQ  bool
		want  string
	}{
		{"ML-DSA-65", 0, true, NISTStatusPQApproved},
		{"ML-DSA-87", 0, false, NISTStatusPQApproved},
		{"SLH-DSA-SHA2-128s", 0, false, NISTStatusPQApproved},
		{"ECDSA-P384", 384, false, NISTStatusInterim2028},
		{"ECDSA-P521", 521, false, NISTStatusInterim2028},
		{"Ed448", 448, false, NISTStatusInterim2028},
		{"RSA-2048", 2048, false, NISTStatusInterim2028},
		{"RSA-4096", 0, false, NISTStatusInterim2028},
		{"ECDSA-P256", 256, false, NISTStatusDeprecated2027},
		{"ECDSA-P224", 224, false, NISTStatusDeprecated2027},
		{"Ed25519", 256, false, NISTStatusDeprecated2027},
		{"ECDSA-P192", 192, false, NISTStatusDisallowed},
		{"RSA-1024", 1024, false, NISTStatusDisallowed},
		{"RSA-1024", 0, false, NISTStatusDisallowed},
		{"DSA-2048", 2048, false, NISTStatusDisallowed},
		{"", 0, false, NISTStatusUnknown},
	}

	for _, tc := range tests {
		got := ClassifyCertKeyNISTStatus(tc.alg, tc.bits, tc.isPQ)
		if got != tc.want {
			t.Errorf("ClassifyCertKeyNISTStatus(%q, %d, %v) = %q, want %q", tc.alg, tc.bits, tc.isPQ, got, tc.want)
		}
	}
}

func TestClassifyCertNISTStatus(t *testing.T) {
	tests := []struct {
		name    string
		keyAlg  string
		keyBits int
		isPQKey bool
		sigAlg  string
		isPQSig bool
		want    string
	}{
		{"PQ leaf", "ML-DSA-87", 0, true, "ML-DSA-87", true, NISTStatusPQApproved},
		{"ECDSA-P384 interim", "ECDSA-P384", 384, false, "ECDSA-SHA384", false, NISTStatusInterim2028},
		{"RSA-2048 interim", "RSA-2048", 2048, false, "RSA-SHA256", false, NISTStatusInterim2028},
		{"ECDSA-P256 deprecated", "ECDSA-P256", 256, false, "ECDSA-SHA256", false, NISTStatusDeprecated2027},
		{"ECDSA-P256 signed by P-384 CA", "ECDSA-P256", 256, false, "ECDSA-SHA384", false, NISTStatusDeprecated2027},
		{"RSA-2048 with SHA-1 disallowed", "RSA-2048", 2048, false, "RSA-SHA1", false, NISTStatusDisallowed},
		{"RSA-1024 with SHA-256 disallowed", "RSA-1024", 1024, false, "RSA-SHA256", false, NISTStatusDisallowed},
		{"DSA disallowed", "DSA-2048", 2048, false, "DSA-SHA256", false, NISTStatusDisallowed},
	}

	for _, tc := range tests {
		got := ClassifyCertNISTStatus(tc.keyAlg, tc.keyBits, tc.isPQKey, tc.sigAlg, tc.isPQSig)
		if got != tc.want {
			t.Errorf("%s: ClassifyCertNISTStatus = %q, want %q", tc.name, got, tc.want)
		}
	}
}
