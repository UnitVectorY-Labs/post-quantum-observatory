package db

import (
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

func TestComputeBackoff(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	if got := ComputeBackoff(scanner.StatusConnectTimeout, 1, now).Sub(now); got != 24*time.Hour {
		t.Errorf("1st failure backoff = %v, want 24h", got)
	}
	if got := ComputeBackoff(scanner.StatusConnectTimeout, 2, now).Sub(now); got != 3*24*time.Hour {
		t.Errorf("2nd failure backoff = %v, want 72h", got)
	}
	if got := ComputeBackoff(scanner.StatusConnectTimeout, 6, now).Sub(now); got != 90*24*time.Hour {
		t.Errorf("6th failure backoff = %v, want 90d", got)
	}
	if got := ComputeBackoff(scanner.StatusDNSNXDomain, 3, now).Sub(now); got != 90*24*time.Hour {
		t.Errorf("3rd NXDOMAIN backoff = %v, want 90d", got)
	}
	if got := ComputeBackoff(scanner.StatusBlocked, 1, now).Sub(now); got != 90*24*time.Hour {
		t.Errorf("blocked backoff = %v, want 90d", got)
	}
}

func TestBuildCNSAReadinessRows(t *testing.T) {
	rows := buildCNSAReadinessRows(cnsaCounts{
		TLS13Domains:  80,
		TLS13Certs:    40,
		CipherDomains: 25,
		CipherCerts:   10,
		KexDomains:    4,
		KexCerts:      2,
		SigDomains:    1,
		SigCerts:      1,
		AllDomains:    1,
		AllCerts:      1,
	}, 100, 50)

	if len(rows) != 5 {
		t.Fatalf("expected 5 CNSA rows, got %d", len(rows))
	}
	if rows[0].Key != "tls13" || rows[0].DomainPct != 80.0 || rows[0].CertPct != 80.0 {
		t.Errorf("unexpected tls13 row: %+v", rows[0])
	}
	if rows[1].Key != "cipher" || rows[1].Allowed != "TLS_AES_256_GCM_SHA384" || rows[1].DomainPct != 25.0 || rows[1].CertPct != 20.0 {
		t.Errorf("unexpected cipher row: %+v", rows[1])
	}
	if rows[2].Key != "kex" || rows[2].Allowed != "ML-KEM-1024" || rows[2].DomainPct != 4.0 || rows[2].CertPct != 4.0 {
		t.Errorf("unexpected kex row: %+v", rows[2])
	}
	if rows[3].Key != "sig" || rows[3].Allowed != "ML-DSA-87" || rows[3].DomainPct != 1.0 || rows[3].CertPct != 2.0 {
		t.Errorf("unexpected sig row: %+v", rows[3])
	}
	if rows[4].Key != "all" || rows[4].DomainPct != 1.0 || rows[4].CertPct != 2.0 {
		t.Errorf("unexpected all row: %+v", rows[4])
	}

	// Zero denominators should not produce NaN or panic.
	zeroRows := buildCNSAReadinessRows(cnsaCounts{}, 0, 0)
	if len(zeroRows) != 5 {
		t.Fatalf("expected 5 zero rows, got %d", len(zeroRows))
	}
	for _, r := range zeroRows {
		if r.DomainPct != 0 || r.CertPct != 0 {
			t.Errorf("expected 0 pct for empty totals, got %+v", r)
		}
	}
}
