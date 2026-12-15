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
		t.Fatalf("expected %d PQ probes, got %d", len(PQProbeAlgorithms), len(res.KexProbes))
	}
	if len(res.ClassicalKexProbes) != len(ClassicalProbeAlgorithms) {
		t.Fatalf("expected %d classical KEX probes, got %d", len(ClassicalProbeAlgorithms), len(res.ClassicalKexProbes))
	}
	if len(res.CipherProbes) != len(CipherProbeSuites) {
		t.Fatalf("expected %d cipher probes, got %d", len(CipherProbeSuites), len(res.CipherProbes))
	}

	wantPQ := map[string]bool{
		"X25519MLKEM768":    true,
		"SecP256r1MLKEM768": false,
		"SecP384r1MLKEM1024": true,
		"ML-KEM-1024":       false,
	}
	for _, p := range res.KexProbes {
		if p.Supported != wantPQ[p.Algorithm] {
			t.Errorf("PQ probe %s: supported=%v (status=%s), want %v", p.Algorithm, p.Supported, p.Status, wantPQ[p.Algorithm])
		}
	}

	wantClassical := map[string]bool{
		"X25519": true,
		"P-256":  false,
		"P-384":  false,
		"P-521":  false,
	}
	for _, p := range res.ClassicalKexProbes {
		if p.Supported != wantClassical[p.Algorithm] {
			t.Errorf("classical probe %s: supported=%v (status=%s), want %v", p.Algorithm, p.Supported, p.Status, wantClassical[p.Algorithm])
		}
	}

	wantCipher := map[string]bool{
		"TLS_AES_256_GCM_SHA384":       true,
		"TLS_CHACHA20_POLY1305_SHA256": true,
		"TLS_AES_128_GCM_SHA256":       true,
		"TLS 1.2 (ECDHE)":              true,
		"TLS 1.2 (Static RSA)":         false,
	}
	for _, p := range res.CipherProbes {
		if p.Supported != wantCipher[p.CipherSuite] {
			t.Errorf("cipher probe %s: supported=%v (status=%s err=%s), want %v", p.CipherSuite, p.Supported, p.Status, p.ErrorMessage, wantCipher[p.CipherSuite])
		}
	}

	// Baseline proved X25519MLKEM768 and 1 TLS 1.3 cipher suite:
	// 1 baseline + 3 PQ + 4 classical + 4 cipher = 12 connections.
	if got := conns.Load(); got != 12 {
		t.Errorf("expected 12 TLS connections, got %d", got)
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
			t.Errorf("expected TLS 1.2 PQ probe %s unsupported, got status=%s supported=%v", p.Algorithm, p.Status, p.Supported)
		}
	}
	// Classical X25519 was already negotiated on baseline; TLS 1.2 (ECDHE) was also proved on baseline.
	// TLS 1.3 cipher suites are skipped without extra connections.
	// Total connections: 1 baseline + 3 remaining classical KEX + 1 remaining TLS 1.2 Static RSA = 5.
	if got := conns.Load(); got != 5 {
		t.Errorf("expected 5 connections for TLS 1.2 host, got %d", got)
	}
}

func TestProbeTLS13CipherSuiteAlert(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 2048)
				_, _ = conn.Read(buf)
				// Respond with TLS fatal handshake_failure alert (level=2, desc=40)
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			}(c)
		}
	}()

	sc := New(5 * time.Second)
	sc.dialOverride = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}

	probe, ok := LookupCipherProbe("TLS_AES_128_GCM_SHA256")
	if !ok {
		t.Fatal("expected TLS_AES_128_GCM_SHA256 probe")
	}
	got := sc.ProbeCipherSuite(context.Background(), "local.example.test", probe)
	if got.Supported || got.Status != ProbeStatusUnsupported {
		t.Fatalf("expected unsupported on TLS alert, got %+v", got)
	}
}

func TestBaselineProvesCipherAndLookup(t *testing.T) {
	if !BaselineProvesCipher("TLS 1.3", "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384") {
		t.Error("expected TLS 1.3 exact match to be proven")
	}
	if BaselineProvesCipher("TLS 1.3", "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384") {
		t.Error("did not expect mismatched TLS 1.3 suite to be proven")
	}
	if !BaselineProvesCipher("TLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS 1.2 (ECDHE)") {
		t.Error("expected TLS 1.2 ECDHE to be proven")
	}
	if !BaselineProvesCipher("TLS 1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS 1.2 (Static RSA)") {
		t.Error("expected TLS 1.2 Static RSA to be proven")
	}
	if alg, ok := LookupKexAlgorithm("X25519"); !ok || alg.PQClass != PQClassClassical {
		t.Errorf("LookupKexAlgorithm(X25519) = (%+v, %v)", alg, ok)
	}
	if alg, ok := LookupKexAlgorithm("ML-KEM-1024"); !ok || alg.PQClass != PQClassPurePQ {
		t.Errorf("LookupKexAlgorithm(ML-KEM-1024) = (%+v, %v)", alg, ok)
	}
}
