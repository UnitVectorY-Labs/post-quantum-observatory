package web

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
)

func TestNewServerParsesTemplates(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(nil, Config{Version: "test", ShowVersion: true}, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if len(srv.templates) != 5 {
		t.Fatalf("expected 5 page templates, got %d", len(srv.templates))
	}
}

func TestHomeAndAboutRenderCNSA2(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(nil, Config{Version: "test", ShowVersion: true}, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	var homeBuf bytes.Buffer
	homeData := srv.baseData("home", "Test Home")
	homeData["Stats"] = &db.DashboardStats{
		Toplist: db.ScopeSummary{ReachableDomains: 100, UniqueLeafCerts: 50},
		NISTTransitionReadiness: []db.TransitionCriterionRow{
			{Key: "default_kex", Requirement: "Default Key Exchange Safe Past 2027", Guidance: "Hybrid/Pure PQ or Interim P-384 / P-521", StatusClass: "pq_approved", DomainCount: 71, UniqueCerts: 36, DomainPct: 71.0, CertPct: 72.0},
			{Key: "combined_2027", Requirement: "Default KEX & Leaf Cert Combined Safe Past 2027", Guidance: "Clears both Dec 31, 2027 <384-bit ECC cutoffs", StatusClass: "pq_approved", DomainCount: 35, UniqueCerts: 18, DomainPct: 35.0, CertPct: 36.0},
		},
		NISTExposureMatrix: []db.TransitionExposureRow{
			{Key: "safe_2028", Label: "Safe Through 2028 (Default KEX & Leaf)", Description: "PQ or P-384/P-521 default KEX with PQ, ECDSA-P384/P-521, or RSA ≥ 2048 leaf", StatusClass: "pq_approved", DomainCount: 35, UniqueCerts: 18, DomainPct: 35.0, CertPct: 36.0},
			{Key: "leaf_2027", Label: "KEX Safe, Leaf Exposed to 2027 Cutoff", Description: "PQ or P-384/P-521 default KEX with deprecated ECDSA-P256 / Ed25519 leaf", StatusClass: "deprecated_2027", DomainCount: 36, UniqueCerts: 18, DomainPct: 36.0, CertPct: 36.0},
		},
		CATransitionBreakdown: []db.CATransitionRow{
			{IssuerOrg: "Google Trust Services", DomainCount: 30, P256Count: 24, P256Pct: 80.0, P384Count: 4, P384Pct: 13.3, RSACount: 2, RSAPct: 6.7, NonLeafP256Count: 22, NonLeafP256Pct: 73.3},
		},
		CNSAReadiness: []db.CNSACriterionRow{
			{Key: "tls13", Requirement: "Protocol Version", Allowed: "TLS 1.3", DomainCount: 80, UniqueCerts: 40, DomainPct: 80.0, CertPct: 80.0},
			{Key: "cipher", Requirement: "Negotiated Cipher Suite", Allowed: "TLS_AES_256_GCM_SHA384", DomainCount: 25, UniqueCerts: 10, DomainPct: 25.0, CertPct: 20.0},
			{Key: "all", Requirement: "All CNSA 2.0 Criteria Observed", Allowed: "TLS 1.3 + AES-256-GCM + ML-KEM-1024 + ML-DSA-87", DomainCount: 0, UniqueCerts: 0, DomainPct: 0.0, CertPct: 0.0},
		},
		CipherSuites: []db.BreakdownRow{
			{Label: "TLS_AES_256_GCM_SHA384", PQClass: "cnsa2", Count: 25, UniqueCert: 10, Percent: 25.0, CertPct: 20.0},
		},
		ClassicalKexSupport: []db.AlgorithmSupportRow{
			{Algorithm: "X25519", PQClass: "classical", SupportedCount: 95, ProbedCount: 100, UniqueCerts: 48, ProbedCerts: 50, SupportPct: 95.0, CertSupportPct: 96.0},
			{Algorithm: "P-256", PQClass: "classical", SupportedCount: 90, ProbedCount: 100, UniqueCerts: 45, ProbedCerts: 50, SupportPct: 90.0, CertSupportPct: 90.0},
			{Algorithm: "P-384", PQClass: "classical", SupportedCount: 88, ProbedCount: 100, UniqueCerts: 44, ProbedCerts: 50, SupportPct: 88.0, CertSupportPct: 88.0},
		},
		CipherSuiteSupport: []db.CipherSupportRow{
			{CipherSuite: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", Category: "cnsa2", SupportedCount: 85, ProbedCount: 100, UniqueCerts: 42, ProbedCerts: 50, SupportPct: 85.0, CertSupportPct: 84.0},
			{CipherSuite: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", Category: "tls13_128", SupportedCount: 84, ProbedCount: 100, UniqueCerts: 41, ProbedCerts: 50, SupportPct: 84.0, CertSupportPct: 82.0},
			{CipherSuite: "TLS 1.2 (Static RSA)", TLSVersion: "TLS 1.2", Category: "tls12_rsa", SupportedCount: 12, ProbedCount: 100, UniqueCerts: 8, ProbedCerts: 50, SupportPct: 12.0, CertSupportPct: 16.0},
		},
		LeafPublicKeys: []db.BreakdownRow{
			{Label: "ECDSA-P256", PQClass: "deprecated_2027", Count: 40, UniqueCert: 20, Percent: 40.0, CertPct: 40.0},
			{Label: "ECDSA-P384", PQClass: "interim_2028", Count: 10, UniqueCert: 5, Percent: 10.0, CertPct: 10.0},
			{Label: "RSA-2048", PQClass: "interim_2028", Count: 50, UniqueCert: 25, Percent: 50.0, CertPct: 50.0},
		},
	}
	if err := srv.templates["home.html"].ExecuteTemplate(&homeBuf, "base", homeData); err != nil {
		t.Fatalf("render home.html failed: %v", err)
	}
	homeHTML := homeBuf.String()
	_, afterTheme, _ := strings.Cut(homeHTML, `id="theme"`)
	themeButton, _, found := strings.Cut(afterTheme, "</button>")
	if !found || !strings.Contains(themeButton, `data-icon="moon"`) || !strings.Contains(themeButton, `data-icon="sun"`) {
		t.Fatal("theme button must provide both icons required by uvy.js")
	}
	for _, want := range []string{
		"USG / NIST Accelerated Transition Readiness",
		"Dec 31, 2027 Exposure Matrix",
		"Certificate Authority Key Distribution",
		"/about#usg-nist-2026",
		"Deprecated · Post-2027",
		"Interim · Through 2028",
		"Disallowed · Static RSA",
		"Google Trust Services",
		"NSA CNSA 2.0 Readiness",
		"TLS_AES_256_GCM_SHA384",
		"/about#cnsa-2-0",
		"Negotiated Cipher Suites",
		"Non-PQ Algorithm Phase-Out",
		"Classical Key Exchange Still Supported",
		"Cipher Suite &amp; Legacy Protocol Support",
		"/about#non-pq-phase-out",
		"X25519",
		"TLS_AES_128_GCM_SHA256",
		"TLS 1.2 (Static RSA)",
	} {
		if !strings.Contains(homeHTML, want) {
			t.Errorf("home.html missing %q", want)
		}
	}

	var aboutBuf bytes.Buffer
	aboutData := srv.baseData("about", "Methodology")
	if err := srv.templates["about.html"].ExecuteTemplate(&aboutBuf, "base", aboutData); err != nil {
		t.Fatalf("render about.html failed: %v", err)
	}
	aboutHTML := aboutBuf.String()
	for _, want := range []string{
		"id=\"usg-nist-2026\"",
		"usg-follow-up-joint-statement-on-post-quantum-cryptography",
		"csrc.nist.gov/projects/crypto-transitions",
		"December 31, 2027",
		"id=\"cnsa-2-0\"",
		"id=\"non-pq-phase-out\"",
		"CSI_CNSA_2.0_FAQ_.PDF",
		"draft-becker-cnsa2-tls-profile",
		"ML-KEM-1024",
		"ML-DSA-87",
		"TLS 1.2 (Static RSA)",
	} {
		if !strings.Contains(aboutHTML, want) {
			t.Errorf("about.html missing %q", want)
		}
	}

	var domainBuf bytes.Buffer
	domainData := srv.baseData("domains", "example.com")
	domDetail := &db.DomainDetail{
		Host:          "example.com",
		EffectiveHost: "example.com",
		CurrentStatus: "ok",
		TLSVersion:    "TLS 1.3",
		KeyExchange:   "X25519MLKEM768",
		KexPQClass:    "hybrid_pq",
		HasPQKex:      true,
		CipherSuite:   "TLS_AES_256_GCM_SHA384",
		LeafKeyAlg:    "ECDSA-P256",
		LeafKeyBits:   256,
		LeafSigAlg:    "ECDSA-SHA256",
		ClassicalKexSupport: []db.DomainKexSupport{
			{Algorithm: "X25519", PQClass: "classical", Status: "supported", Supported: true},
			{Algorithm: "P-384", PQClass: "classical", Status: "supported", Supported: true},
		},
		CipherSupport: []db.DomainCipherSupport{
			{CipherSuite: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", Category: "tls13_128", Status: "unsupported", Supported: false},
			{CipherSuite: "TLS 1.2 (Static RSA)", TLSVersion: "TLS 1.2", Category: "tls12_rsa", Status: "unsupported", Supported: false},
		},
		Certificates: []db.CertDetail{
			{Position: 0, SubjectCN: "example.com", IssuerOrg: "Google Trust Services", PublicKeyAlg: "ECDSA-P256", PublicKeyBits: 256, SignatureAlg: "ECDSA-SHA256"},
			{Position: 1, SubjectCN: "WE1", IssuerOrg: "Google Trust Services LLC", PublicKeyAlg: "ECDSA-P256", PublicKeyBits: 256, SignatureAlg: "ECDSA-SHA384"},
		},
	}
	domDetail.Transition = db.ComputeDomainTransitionSummary(domDetail)
	domainData["Domain"] = domDetail
	if err := srv.templates["domain.html"].ExecuteTemplate(&domainBuf, "base", domainData); err != nil {
		t.Fatalf("render domain.html failed: %v", err)
	}
	domainHTML := domainBuf.String()
	for _, want := range []string{
		"USG / NIST Transition Assessment",
		"2027 Certificate Exposure",
		"Deprecated · Post-2027",
		"Interim · Through 2028",
		"WE1 (ECDSA-P256)",
		"Non-PQ Key Exchange &amp; Cipher Suite Support",
		"Classical Key Exchange",
		"Cipher Suites &amp; Legacy Protocols",
		"X25519",
		"TLS_AES_128_GCM_SHA256",
	} {
		if !strings.Contains(domainHTML, want) {
			t.Errorf("domain.html missing %q", want)
		}
	}
}
