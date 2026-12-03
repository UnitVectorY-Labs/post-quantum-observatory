package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestClassifyCurveID(t *testing.T) {
	tests := []struct {
		id        tls.CurveID
		wantName  string
		wantClass string
	}{
		{tls.X25519MLKEM768, "X25519MLKEM768", PQClassHybridPQ},
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", PQClassHybridPQ},
		{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", PQClassHybridPQ},
		{tls.MLKEM1024, "ML-KEM-1024", PQClassPurePQ},
		{tls.X25519, "X25519", PQClassClassical},
		{tls.CurveP256, "P-256", PQClassClassical},
		{0, "None (RSA/Static)", PQClassLegacy},
	}
	for _, tc := range tests {
		name, cls := ClassifyCurveID(tc.id)
		if name != tc.wantName || cls != tc.wantClass {
			t.Errorf("ClassifyCurveID(%v) = (%q, %q), want (%q, %q)", tc.id, name, cls, tc.wantName, tc.wantClass)
		}
	}
}

func TestExtractCertInfo(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.org", Organization: []string{"Test Org"}},
		Issuer:       pkix.Name{CommonName: "Test CA", Organization: []string{"Test Org"}},
		DNSNames:     []string{"test.example.org", "www.test.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	info := ExtractCertInfo(cert)
	if len(info.CertHash) != 32 {
		t.Fatalf("expected 32-byte cert hash, got %d", len(info.CertHash))
	}
	if info.PublicKeyAlg != "ECDSA-P256" || info.PublicKeyBits != 256 || info.IsPQKey {
		t.Errorf("unexpected public key classification: %+v", info)
	}
	if info.SignatureAlg != "ECDSA-SHA256" || info.IsPQSig {
		t.Errorf("unexpected signature classification: %+v", info)
	}
	if info.SANCount != 2 || info.IssuerOrg != "Test Org" {
		t.Errorf("unexpected cert metadata: %+v", info)
	}
}
