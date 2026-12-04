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
		CNSAReadiness: []db.CNSACriterionRow{
			{Key: "tls13", Requirement: "Protocol Version", Allowed: "TLS 1.3", DomainCount: 80, UniqueCerts: 40, DomainPct: 80.0, CertPct: 80.0},
			{Key: "cipher", Requirement: "Negotiated Cipher Suite", Allowed: "TLS_AES_256_GCM_SHA384", DomainCount: 25, UniqueCerts: 10, DomainPct: 25.0, CertPct: 20.0},
			{Key: "all", Requirement: "All CNSA 2.0 Criteria Observed", Allowed: "TLS 1.3 + AES-256-GCM + ML-KEM-1024 + ML-DSA-87", DomainCount: 0, UniqueCerts: 0, DomainPct: 0.0, CertPct: 0.0},
		},
		CipherSuites: []db.BreakdownRow{
			{Label: "TLS_AES_256_GCM_SHA384", PQClass: "cnsa2", Count: 25, UniqueCert: 10, Percent: 25.0, CertPct: 20.0},
		},
	}
	if err := srv.templates["home.html"].ExecuteTemplate(&homeBuf, "base", homeData); err != nil {
		t.Fatalf("render home.html failed: %v", err)
	}
	homeHTML := homeBuf.String()
	for _, want := range []string{"NSA CNSA 2.0 Readiness", "TLS_AES_256_GCM_SHA384", "/about#cnsa-2-0", "Negotiated Cipher Suites"} {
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
	for _, want := range []string{"id=\"cnsa-2-0\"", "CSI_CNSA_2.0_FAQ_.PDF", "draft-becker-cnsa2-tls-profile", "ML-KEM-1024", "ML-DSA-87"} {
		if !strings.Contains(aboutHTML, want) {
			t.Errorf("about.html missing %q", want)
		}
	}
}
