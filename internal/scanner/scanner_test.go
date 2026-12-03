package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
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

func startLocalTLSServer(t *testing.T, curves []tls.CurveID, maxVersion uint16) (string, *atomic.Int32) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "local.example.test"},
		DNSNames:     []string{"local.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	srvCfg := &tls.Config{
		Certificates:     []tls.Certificate{tlsCert},
		CurvePreferences: curves,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       maxVersion,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), &conns
}

func TestScanWithProbesMultiPQ(t *testing.T) {
	addr, conns := startLocalTLSServer(t, []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
	}, tls.VersionTLS13)

	sc := New(5 * time.Second)
	sc.dialOverride = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	res := sc.ScanWithProbes(context.Background(), "local.example.test", false, 0)
	if res.Status != StatusOK {
		t.Fatalf("expected StatusOK, got %s (%s)", res.Status, res.ErrorMessage)
	}
	if res.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("expected baseline KeyExchange X25519MLKEM768, got %s", res.KeyExchange)
	}
	if len(res.KexProbes) != len(PQProbeAlgorithms) {
		t.Fatalf("expected %d probes, got %d", len(PQProbeAlgorithms), len(res.KexProbes))
	}

	want := map[string]bool{
		"X25519MLKEM768":    true,
		"SecP256r1MLKEM768": false,
		"SecP384r1MLKEM1024": true,
		"ML-KEM-1024":       false,
	}
	for _, p := range res.KexProbes {
		if p.Supported != want[p.Algorithm] {
			t.Errorf("probe %s: supported=%v (status=%s), want %v", p.Algorithm, p.Supported, p.Status, want[p.Algorithm])
		}
	}
	// Baseline already proved X25519MLKEM768, so only 1 + 3 = 4 total connections should be made.
	if got := conns.Load(); got != 4 {
		t.Errorf("expected 4 TLS connections (1 baseline + 3 remaining probes), got %d", got)
	}
}

func TestScanWithProbesTLS12SkipsPQConnections(t *testing.T) {
	addr, conns := startLocalTLSServer(t, []tls.CurveID{tls.X25519}, tls.VersionTLS12)

	sc := New(5 * time.Second)
	sc.dialOverride = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	res := sc.ScanWithProbes(context.Background(), "local.example.test", false, 0)
	if res.Status != StatusOK || res.TLSVersion != "TLS 1.2" {
		t.Fatalf("expected TLS 1.2 OK, got status=%s tls=%s", res.Status, res.TLSVersion)
	}
	for _, p := range res.KexProbes {
		if p.Supported || p.Status != ProbeStatusUnsupported {
			t.Errorf("expected TLS 1.2 probe %s unsupported, got status=%s supported=%v", p.Algorithm, p.Status, p.Supported)
		}
	}
	if got := conns.Load(); got != 1 {
		t.Errorf("expected exactly 1 connection for TLS 1.2 host, got %d", got)
	}
}
