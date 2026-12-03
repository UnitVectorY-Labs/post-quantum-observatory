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
