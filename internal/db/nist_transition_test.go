package db

import (
	"strings"
	"testing"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

func TestBuildNISTTransitionRows(t *testing.T) {
	criteria, exposure := buildNISTTransitionRows(nistTransitionCounts{
		DefaultKexSafeDomains:  710,
		DefaultKexSafeCerts:    680,
		LeafSafeDomains:        600,
		LeafSafeCerts:          570,
		ChainCleanDomains:      595,
		ChainCleanCerts:        565,
		CombinedSafeDomains:    350,
		CombinedSafeCerts:      330,
		NoLegacyDomains:        580,
		NoLegacyCerts:          550,
		StaticRSAProbedDomains: 990,
		StaticRSAProbedCerts:   950,
		NoWeakFallbackDomains:  5,
		NoWeakFallbackCerts:    5,
		Safe2028Domains:        350,
		Safe2028Certs:          330,
		Leaf2027Domains:        360,
		Leaf2027Certs:          350,
		Kex2027Domains:         250,
		Kex2027Certs:           240,
		Both2027Domains:        38,
		Both2027Certs:          35,
		DisallowedDomains:      2,
		DisallowedCerts:        2,
	}, 1000, 960)

	if len(criteria) != 6 {
		t.Fatalf("expected 6 criteria rows, got %d", len(criteria))
	}
	if criteria[0].Key != "default_kex" || criteria[0].DomainPct != 71.0 {
		t.Errorf("unexpected default_kex row: %+v", criteria[0])
	}
	if criteria[3].Key != "combined_2027" || criteria[3].DomainPct != 35.0 {
		t.Errorf("unexpected combined_2027 row: %+v", criteria[3])
	}
	if len(exposure) != 5 {
		t.Fatalf("expected 5 exposure rows (with disallowed > 0), got %d", len(exposure))
	}
	if exposure[1].Key != "leaf_2027" || exposure[1].DomainPct != 36.0 {
		t.Errorf("unexpected leaf_2027 exposure row: %+v", exposure[1])
	}

	// Zero counts should not panic or produce NaN and should omit empty disallowed bucket.
	zeroCriteria, zeroExposure := buildNISTTransitionRows(nistTransitionCounts{}, 0, 0)
	if len(zeroCriteria) != 6 || len(zeroExposure) != 4 {
		t.Fatalf("unexpected zero row counts: criteria=%d exposure=%d", len(zeroCriteria), len(zeroExposure))
	}
	for _, r := range zeroCriteria {
		if r.DomainPct != 0 || r.CertPct != 0 {
			t.Errorf("expected 0 pct on empty totals, got %+v", r)
		}
	}
}

func TestComputeDomainTransitionSummary(t *testing.T) {
	// 1. PQ KEX + ECDSA-P256 leaf + ECDSA-P256 WE1 intermediate (2027 cert cliff)
	cf := &DomainDetail{
		CurrentStatus:   scanner.StatusOK,
		TLSVersion:      "TLS 1.3",
		KeyExchange:     "X25519MLKEM768",
		KexPQClass:      scanner.PQClassHybridPQ,
		HasPQKex:        true,
		LeafKeyAlg:      "ECDSA-P256",
		LeafKeyBits:     256,
		LeafSigAlg:      "ECDSA-SHA256",
		ChainSigPQClass: scanner.PQClassClassical,
		ClassicalKexSupport: []DomainKexSupport{
			{Algorithm: "X25519", Status: scanner.ProbeStatusSupported, Supported: true},
			{Algorithm: "P-256", Status: scanner.ProbeStatusSupported, Supported: true},
			{Algorithm: "P-384", Status: scanner.ProbeStatusSupported, Supported: true},
		},
		CipherSupport: []DomainCipherSupport{
			{CipherSuite: "TLS 1.2 (Static RSA)", Status: scanner.ProbeStatusUnsupported, Supported: false},
		},
		Certificates: []CertDetail{
			{Position: 0, SubjectCN: "example.com", PublicKeyAlg: "ECDSA-P256", PublicKeyBits: 256, SignatureAlg: "ECDSA-SHA256"},
			{Position: 1, SubjectCN: "WE1", PublicKeyAlg: "ECDSA-P256", PublicKeyBits: 256, SignatureAlg: "ECDSA-SHA384"},
		},
	}
	s := ComputeDomainTransitionSummary(cf)
	if s == nil {
		t.Fatal("expected non-nil summary")
	}
	if s.OverallStatus != scanner.NISTStatusDeprecated2027 || s.OverallLabel != "2027 Certificate Exposure" {
		t.Errorf("unexpected overall posture: %s / %s", s.OverallStatus, s.OverallLabel)
	}
	if s.DefaultKexStatus != scanner.NISTStatusPQApproved {
		t.Errorf("expected PQ approved default KEX, got %s", s.DefaultKexStatus)
	}
	if s.ChainStatus != scanner.NISTStatusDeprecated2027 || !strings.Contains(s.ChainNote, "WE1") {
		t.Errorf("expected WE1 intermediate warning, got %s: %s", s.ChainStatus, s.ChainNote)
	}

	// 2. Strictest PQ Post-2027 Ready domain
	strict := &DomainDetail{
		CurrentStatus:   scanner.StatusOK,
		TLSVersion:      "TLS 1.3",
		KeyExchange:     "SecP384r1MLKEM1024",
		KexPQClass:      scanner.PQClassHybridPQ,
		HasPQKex:        true,
		LeafKeyAlg:      "ECDSA-P384",
		LeafKeyBits:     384,
		LeafSigAlg:      "ECDSA-SHA384",
		ChainSigPQClass: scanner.PQClassClassical,
		ClassicalKexSupport: []DomainKexSupport{
			{Algorithm: "X25519", Status: scanner.ProbeStatusUnsupported, Supported: false},
			{Algorithm: "P-256", Status: scanner.ProbeStatusUnsupported, Supported: false},
			{Algorithm: "P-384", Status: scanner.ProbeStatusSupported, Supported: true},
		},
		CipherSupport: []DomainCipherSupport{
			{CipherSuite: "TLS 1.2 (Static RSA)", Status: scanner.ProbeStatusUnsupported, Supported: false},
		},
		Certificates: []CertDetail{
			{Position: 0, SubjectCN: "strict.example", PublicKeyAlg: "ECDSA-P384", PublicKeyBits: 384, SignatureAlg: "ECDSA-SHA384"},
			{Position: 1, SubjectCN: "Intermediate P-384", PublicKeyAlg: "ECDSA-P384", PublicKeyBits: 384, SignatureAlg: "ECDSA-SHA384"},
		},
	}
	sStrict := ComputeDomainTransitionSummary(strict)
	if sStrict.OverallStatus != scanner.NISTStatusPQApproved || sStrict.OverallLabel != "Post-2027 Ready" {
		t.Errorf("expected Post-2027 Ready, got %s / %s", sStrict.OverallStatus, sStrict.OverallLabel)
	}

	// 3. Domain with TLS 1.2 Static RSA triggers Immediate Mitigation Needed
	legacy := &DomainDetail{
		CurrentStatus: scanner.StatusOK,
		TLSVersion:    "TLS 1.3",
		KeyExchange:   "X25519MLKEM768",
		KexPQClass:    scanner.PQClassHybridPQ,
		HasPQKex:      true,
		LeafKeyAlg:    "RSA-2048",
		LeafKeyBits:   2048,
		LeafSigAlg:    "RSA-SHA256",
		CipherSupport: []DomainCipherSupport{
			{CipherSuite: "TLS 1.2 (Static RSA)", Status: scanner.ProbeStatusSupported, Supported: true},
		},
	}
	sLegacy := ComputeDomainTransitionSummary(legacy)
	if sLegacy.OverallStatus != scanner.NISTStatusDisallowed || sLegacy.LegacyTransportStatus != scanner.NISTStatusDisallowed {
		t.Errorf("expected disallowed legacy transport, got overall=%s legacy=%s", sLegacy.OverallStatus, sLegacy.LegacyTransportStatus)
	}

	// 4. Unreachable domain returns nil
	if got := ComputeDomainTransitionSummary(&DomainDetail{CurrentStatus: scanner.StatusConnectTimeout}); got != nil {
		t.Errorf("expected nil summary for unreachable domain, got %+v", got)
	}
}
