package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

// Repository provides PostgreSQL persistence and query methods.
type Repository struct {
	db *DB
}

// NewRepository constructs a Repository backed by db.
func NewRepository(db *DB) *Repository {
	return &Repository{db: db}
}

// ToplistEntry represents a domain and its rank from a top-domains list.
type ToplistEntry struct {
	Host string
	Rank int
}

// ScanJob represents a row in scan_queue.
type ScanJob struct {
	ID            int64
	Host          string
	PublicConsent bool
	Status        string
	DomainID      sql.NullInt64
	ErrorMessage  string
	RequestedAt   time.Time
	StartedAt     sql.NullTime
	CompletedAt   sql.NullTime
}

// DueDomain represents a domain scheduled for background baseline scanning.
type DueDomain struct {
	ID   int64
	Host string
}

// DueKexProbe represents a single scheduled key exchange probe for a domain.
type DueKexProbe struct {
	DomainID      int64
	Host          string
	EffectiveHost string
	Algorithm     string
}

// DueCipherProbe represents a single scheduled cipher suite probe for a domain.
type DueCipherProbe struct {
	DomainID      int64
	Host          string
	EffectiveHost string
	CipherSuite   string
}

// BreakdownRow holds a single algorithm/category count and percentage.
type BreakdownRow struct {
	Label      string
	PQClass    string
	Count      int
	UniqueCert int
	Percent    float64
	CertPct    float64
}

// AlgorithmSupportRow holds per-algorithm PQ key exchange support stats.
// Because a single domain can support multiple PQ algorithms, percentages are
// computed independently against the number of reachable domains probed for
// that algorithm.
type AlgorithmSupportRow struct {
	Algorithm      string
	PQClass        string
	SupportedCount int
	ProbedCount    int
	PendingCount   int
	ErrorCount     int
	UniqueCerts    int
	ProbedCerts    int
	SupportPct     float64
	CertSupportPct float64
}

// CipherSupportRow holds per-cipher-suite support stats across probed reachable domains.
type CipherSupportRow struct {
	CipherSuite    string
	TLSVersion     string
	Category       string
	SupportedCount int
	ProbedCount    int
	PendingCount   int
	ErrorCount     int
	UniqueCerts    int
	ProbedCerts    int
	SupportPct     float64
	CertSupportPct float64
}

// DomainCipherSupport represents the probe result for one cipher suite or family on a domain.
type DomainCipherSupport struct {
	CipherSuite  string
	TLSVersion   string
	Category     string
	Status       string
	Supported    bool
	ErrorMessage string
	LastProbedAt sql.NullTime
	NextProbeAt  sql.NullTime
}

// KexCombinationRow holds counts for a mutually exclusive set of supported PQ
// key exchange algorithms across fully probed reachable domains.
type KexCombinationRow struct {
	Algorithms  []string
	Label       string
	Count       int
	UniqueCerts int
	Percent     float64
	CertPct     float64
}

// DomainKexSupport represents the probe result for one PQ algorithm on a domain.
type DomainKexSupport struct {
	Algorithm         string
	PQClass           string
	Status            string
	Supported         bool
	HelloRetryRequest bool
	ErrorMessage      string
	LastProbedAt      sql.NullTime
	NextProbeAt       sql.NullTime
}

// ScopeSummary holds aggregate KPIs for a survey scope (toplist or submissions).
type ScopeSummary struct {
	TotalDomains        int
	ScannedDomains      int
	PendingDomains      int
	ReachableDomains    int
	UnreachableDomains  int
	ProbedDomains       int
	PartialProbeDomains int
	PQKexDomains        int
	HybridPQKexDomains  int
	PurePQKexDomains    int
	BothHybridAndPure   int
	ClassicalKex        int
	LegacyKex           int
	PQSigDomains        int
	WWFallbackDomains   int
	UniqueLeafCerts     int
	UniqueCertsPQKex    int
	UniqueCertsPQSig    int
	UniqueApexes        int
	UniqueApexesPQKex   int
	PQKexPct            float64
	PQSigPct            float64
	UniqueCertPQKexPct  float64
	UniqueApexPQKexPct  float64
	ReachablePct        float64
}

// SharedCertSummary shows the most-shared leaf certificates in the survey.
type SharedCertSummary struct {
	CertHashHex  string
	SubjectCN    string
	IssuerOrg    string
	SignatureAlg string
	PublicKeyAlg string
	SANCount     int
	DomainCount  int
}

// CNSACriterionRow holds domain and unique-certificate counts for one
// requirement of the NSA CNSA 2.0 TLS 1.3 profile (or all requirements combined).
type CNSACriterionRow struct {
	Key         string
	Requirement string
	Allowed     string
	DomainCount int
	UniqueCerts int
	DomainPct   float64
	CertPct     float64
}

// DashboardStats holds all aggregations rendered on the home dashboard.
type DashboardStats struct {
	Toplist                 ScopeSummary
	Submissions             ScopeSummary
	PQAlgorithmSupport      []AlgorithmSupportRow
	ClassicalKexSupport     []AlgorithmSupportRow
	CipherSuiteSupport      []CipherSupportRow
	PQCombinations          []KexCombinationRow
	CNSAReadiness           []CNSACriterionRow
	NISTTransitionReadiness []TransitionCriterionRow
	NISTExposureMatrix      []TransitionExposureRow
	CATransitionBreakdown   []CATransitionRow
	KeyExchanges            []BreakdownRow
	CipherSuites            []BreakdownRow
	LeafSignatures          []BreakdownRow
	LeafPublicKeys          []BreakdownRow
	TLSVersions             []BreakdownRow
	ErrorBreakdown          []BreakdownRow
	TopSharedCerts          []SharedCertSummary
	QueuePending            int
	PendingKexProbes        int
	LastScanTime            sql.NullTime
}

// DomainListFilter filters the public post-quantum browse directory.
type DomainListFilter struct {
	View        string // "kex" (default) or "sig"
	Query       string
	KexClass    string
	PQAlgorithm string
	Source      string
	Page        int
	PageSize    int
}

// DomainListItem is a compact row for the browse table.
type DomainListItem struct {
	Host            string
	EffectiveHost   string
	UsedWWFallback  bool
	IsToplist       bool
	ToplistRank     sql.NullInt32
	CurrentStatus   string
	TLSVersion      string
	KeyExchange     string
	KexPQClass      string
	SupportedPQKex  []string
	PQProbeStatus   string
	LeafSigAlg      string
	LeafKeyAlg      string
	ChainSigPQClass string
	IssuerOrg       string
	LastScannedAt   sql.NullTime
}

// DomainListResult holds paginated browse results.
type DomainListResult struct {
	Items      []DomainListItem
	TotalCount int
	Page       int
	PageSize   int
	TotalPages int
}

// DomainHistoryItem represents a change-tracked historical observation interval.
type DomainHistoryItem struct {
	EffectiveHost   string
	Status          string
	TLSVersion      string
	CipherSuite     string
	KeyExchange     string
	KexPQClass      string
	SupportedPQKex  []string
	LeafSigAlg      string
	LeafKeyAlg      string
	ChainSigPQClass string
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	SeenCount       int
}

// CertDetail represents a certificate in a domain's presented chain.
type CertDetail struct {
	Position      int
	CertHashHex   string
	SubjectCN     string
	IssuerCN      string
	IssuerOrg     string
	PublicKeyAlg  string
	PublicKeyBits int
	SignatureAlg  string
	IsPQKey       bool
	IsPQSig       bool
	SANCount      int
	NotBefore     time.Time
	NotAfter      time.Time
}

// DomainDetail holds the full inspection view for a single domain.
type DomainDetail struct {
	ID                  int64
	Host                string
	ApexDomain          string
	EffectiveHost       string
	UsedWWFallback      bool
	IsToplist           bool
	ToplistRank         sql.NullInt32
	IsPublic            bool
	PublicConsent       bool
	Source              string
	CurrentStatus       string
	CurrentError        string
	TLSVersion          string
	CipherSuite         string
	KeyExchange         string
	KexPQClass          string
	SupportedPQKex      []string
	HasPQKex            bool
	HasHybridPQKex      bool
	HasPurePQKex        bool
	PQProbeStatus       string
	LeafSigAlg          string
	LeafKeyAlg          string
	LeafKeyBits         int
	ChainSigPQClass     string
	HelloRetryRequest   bool
	ALPN                string
	LastScannedAt       sql.NullTime
	NextScanAt          sql.NullTime
	ConsecutiveFailures int
	TotalScans          int
	SharedCertCount     int
	KexSupport          []DomainKexSupport
	ClassicalKexSupport []DomainKexSupport
	CipherSupport       []DomainCipherSupport
	Certificates        []CertDetail
	History             []DomainHistoryItem
	Transition          *DomainTransitionSummary
}

// ComputeBackoff calculates the next scan time for a failed scan so unreachable
// domains are not recrawled every week indefinitely.
func ComputeBackoff(status string, consecutiveFailures int, now time.Time) time.Time {
	if status == scanner.StatusDNSNXDomain && consecutiveFailures >= 3 {
		return now.Add(90 * 24 * time.Hour)
	}
	if status == scanner.StatusBlocked {
		return now.Add(90 * 24 * time.Hour)
	}
	switch consecutiveFailures {
	case 1:
		return now.Add(24 * time.Hour)
	case 2:
		return now.Add(3 * 24 * time.Hour)
	case 3:
		return now.Add(7 * 24 * time.Hour)
	case 4:
		return now.Add(14 * 24 * time.Hour)
	case 5:
		return now.Add(30 * 24 * time.Hour)
	default:
		return now.Add(90 * 24 * time.Hour)
	}
}

// BulkUpsertToplist inserts or updates top-list domains in a single transaction batch.
func (r *Repository) BulkUpsertToplist(ctx context.Context, entries []ToplistEntry) (int, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO domains (host, apex_domain, is_toplist, toplist_rank, is_public, source)
		VALUES ($1, $2, TRUE, $3, TRUE, 'toplist')
		ON CONFLICT (host) DO UPDATE SET
			is_toplist = TRUE,
			toplist_rank = EXCLUDED.toplist_rank,
			is_public = TRUE,
			updated_at = NOW()
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	count := 0
	for _, e := range entries {
		apex := domain.ApexDomain(e.Host)
		if _, err := stmt.ExecContext(ctx, e.Host, apex, e.Rank); err != nil {
			return count, fmt.Errorf("upsert %s: %w", e.Host, err)
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// EnqueueScan adds an on-demand scan request to scan_queue.
func (r *Repository) EnqueueScan(ctx context.Context, host string, publicConsent bool) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO scan_queue (host, public_consent, status)
		VALUES ($1, $2, 'pending')
		RETURNING id
	`, host, publicConsent).Scan(&id)
	return id, err
}

// RecentDomainScan checks whether host was scanned or queued within cooldown.
func (r *Repository) RecentDomainScan(ctx context.Context, host string, cooldown time.Duration) (bool, time.Duration, error) {
	var last time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT GREATEST(
			COALESCE((SELECT last_scanned_at FROM domains WHERE host = $1), '1970-01-01'::timestamptz),
			COALESCE((SELECT MAX(requested_at) FROM scan_queue WHERE host = $1), '1970-01-01'::timestamptz)
		)
	`, host).Scan(&last)
	if err != nil {
		return false, 0, err
	}
	elapsed := time.Since(last)
	if elapsed < cooldown {
		return true, cooldown - elapsed, nil
	}
	return false, 0, nil
}

// GetScanJob fetches a scan_queue job by ID.
func (r *Repository) GetScanJob(ctx context.Context, id int64) (*ScanJob, error) {
	j := &ScanJob{}
	err := r.db.QueryRowContext(ctx, `
		SELECT id, host, public_consent, status, domain_id, error_message, requested_at, started_at, completed_at
		FROM scan_queue
		WHERE id = $1
	`, id).Scan(&j.ID, &j.Host, &j.PublicConsent, &j.Status, &j.DomainID, &j.ErrorMessage, &j.RequestedAt, &j.StartedAt, &j.CompletedAt)
	if err != nil {
		return nil, err
	}
	return j, nil
}

// ClaimNextScanJob atomically claims the oldest pending scan_queue job.
func (r *Repository) ClaimNextScanJob(ctx context.Context) (*ScanJob, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	j := &ScanJob{}
	err = tx.QueryRowContext(ctx, `
		SELECT id, host, public_consent, status, requested_at
		FROM scan_queue
		WHERE status = 'pending'
		ORDER BY requested_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	`).Scan(&j.ID, &j.Host, &j.PublicConsent, &j.Status, &j.RequestedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE scan_queue SET status = 'running', started_at = NOW() WHERE id = $1
	`, j.ID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	j.Status = "running"
	return j, nil
}

// CompleteScanJob marks a scan_queue job as completed or failed.
func (r *Repository) CompleteScanJob(ctx context.Context, jobID int64, domainID int64, errMsg string) error {
	status := "completed"
	if errMsg != "" {
		status = "failed"
	}
	var domID any
	if domainID > 0 {
		domID = domainID
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE scan_queue
		SET status = $2, domain_id = $3, error_message = $4, completed_at = NOW()
		WHERE id = $1
	`, jobID, status, domID, errMsg)
	return err
}

// RecoverStaleJobs resets any scan_queue jobs stuck in 'running' for more than 5 minutes
// (e.g. after a worker pod restart).
func (r *Repository) RecoverStaleJobs(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE scan_queue
		SET status = 'pending', started_at = NULL
		WHERE status = 'running' AND started_at < NOW() - INTERVAL '5 minutes'
	`)
	return err
}

// NextDueToplistDomain returns the next single toplist domain due for scanning.
// If maxRank > 0, only domains with toplist_rank <= maxRank are considered.
func (r *Repository) NextDueToplistDomain(ctx context.Context, maxRank int) (*DueDomain, error) {
	d := &DueDomain{}
	var err error
	if maxRank > 0 {
		err = r.db.QueryRowContext(ctx, `
			SELECT id, host
			FROM domains
			WHERE is_toplist = TRUE
			  AND toplist_rank <= $1
			  AND (next_scan_at IS NULL OR next_scan_at <= NOW())
			ORDER BY next_scan_at ASC NULLS FIRST, toplist_rank ASC NULLS LAST, id ASC
			LIMIT 1
		`, maxRank).Scan(&d.ID, &d.Host)
	} else {
		err = r.db.QueryRowContext(ctx, `
			SELECT id, host
			FROM domains
			WHERE is_toplist = TRUE
			  AND (next_scan_at IS NULL OR next_scan_at <= NOW())
			ORDER BY next_scan_at ASC NULLS FIRST, toplist_rank ASC NULLS LAST, id ASC
			LIMIT 1
		`).Scan(&d.ID, &d.Host)
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// NextDueKexProbe returns the next single staggered key exchange probe due
// for a reachable top-list domain, prioritizing PQ probes before classical ones.
func (r *Repository) NextDueKexProbe(ctx context.Context, maxRank int) (*DueKexProbe, error) {
	p := &DueKexProbe{}
	var err error
	if maxRank > 0 {
		err = r.db.QueryRowContext(ctx, `
			SELECT ks.domain_id, d.host, COALESCE(NULLIF(d.effective_host, ''), d.host), ks.algorithm
			FROM domain_kex_support ks
			JOIN domains d ON d.id = ks.domain_id
			WHERE ks.status = 'pending'
			  AND (ks.next_probe_at IS NULL OR ks.next_probe_at <= NOW())
			  AND d.current_status = 'ok'
			  AND d.is_toplist = TRUE
			  AND d.toplist_rank <= $1
			ORDER BY CASE WHEN ks.pq_class IN ('hybrid_pq', 'pure_pq') THEN 0 ELSE 1 END,
			         ks.next_probe_at ASC NULLS FIRST, d.toplist_rank ASC NULLS LAST, ks.domain_id ASC
			LIMIT 1
		`, maxRank).Scan(&p.DomainID, &p.Host, &p.EffectiveHost, &p.Algorithm)
	} else {
		err = r.db.QueryRowContext(ctx, `
			SELECT ks.domain_id, d.host, COALESCE(NULLIF(d.effective_host, ''), d.host), ks.algorithm
			FROM domain_kex_support ks
			JOIN domains d ON d.id = ks.domain_id
			WHERE ks.status = 'pending'
			  AND (ks.next_probe_at IS NULL OR ks.next_probe_at <= NOW())
			  AND d.current_status = 'ok'
			  AND d.is_toplist = TRUE
			ORDER BY CASE WHEN ks.pq_class IN ('hybrid_pq', 'pure_pq') THEN 0 ELSE 1 END,
			         ks.next_probe_at ASC NULLS FIRST, d.toplist_rank ASC NULLS LAST, ks.domain_id ASC
			LIMIT 1
		`).Scan(&p.DomainID, &p.Host, &p.EffectiveHost, &p.Algorithm)
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// NextDueCipherProbe returns the next single staggered cipher suite probe due
// for a reachable top-list domain.
func (r *Repository) NextDueCipherProbe(ctx context.Context, maxRank int) (*DueCipherProbe, error) {
	p := &DueCipherProbe{}
	var err error
	if maxRank > 0 {
		err = r.db.QueryRowContext(ctx, `
			SELECT cs.domain_id, d.host, COALESCE(NULLIF(d.effective_host, ''), d.host), cs.cipher_suite
			FROM domain_cipher_support cs
			JOIN domains d ON d.id = cs.domain_id
			WHERE cs.status = 'pending'
			  AND (cs.next_probe_at IS NULL OR cs.next_probe_at <= NOW())
			  AND d.current_status = 'ok'
			  AND d.is_toplist = TRUE
			  AND d.toplist_rank <= $1
			ORDER BY cs.next_probe_at ASC NULLS FIRST, d.toplist_rank ASC NULLS LAST, cs.domain_id ASC
			LIMIT 1
		`, maxRank).Scan(&p.DomainID, &p.Host, &p.EffectiveHost, &p.CipherSuite)
	} else {
		err = r.db.QueryRowContext(ctx, `
			SELECT cs.domain_id, d.host, COALESCE(NULLIF(d.effective_host, ''), d.host), cs.cipher_suite
			FROM domain_cipher_support cs
			JOIN domains d ON d.id = cs.domain_id
			WHERE cs.status = 'pending'
			  AND (cs.next_probe_at IS NULL OR cs.next_probe_at <= NOW())
			  AND d.current_status = 'ok'
			  AND d.is_toplist = TRUE
			ORDER BY cs.next_probe_at ASC NULLS FIRST, d.toplist_rank ASC NULLS LAST, cs.domain_id ASC
			LIMIT 1
		`).Scan(&p.DomainID, &p.Host, &p.EffectiveHost, &p.CipherSuite)
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// RecordCipherProbeResult persists a single cipher suite probe result.
func (r *Repository) RecordCipherProbeResult(ctx context.Context, domainID int64, probe scanner.CipherProbeResult) error {
	now := time.Now().UTC()
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO domain_cipher_support (
			domain_id, cipher_suite, tls_version, category, status, supported,
			error_message, last_probed_at, next_probe_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)
		ON CONFLICT (domain_id, cipher_suite) DO UPDATE SET
			tls_version = EXCLUDED.tls_version,
			category = EXCLUDED.category,
			status = EXCLUDED.status,
			supported = EXCLUDED.supported,
			error_message = EXCLUDED.error_message,
			last_probed_at = EXCLUDED.last_probed_at,
			next_probe_at = NULL
	`, domainID, probe.CipherSuite, probe.TLSVersion, probe.Category,
		probe.Status, probe.Supported, probe.ErrorMessage, now)
	return err
}

// RecordKexProbeResult persists a single PQ algorithm probe result, recomputes
// the domain's summary PQ support fields, and keeps domain_history in sync.
func (r *Repository) RecordKexProbeResult(ctx context.Context, domainID int64, probe scanner.KexProbeResult) error {
	now := time.Now().UTC()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO domain_kex_support (
			domain_id, algorithm, pq_class, status, supported,
			hello_retry_request, error_message, last_probed_at, next_probe_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)
		ON CONFLICT (domain_id, algorithm) DO UPDATE SET
			pq_class = EXCLUDED.pq_class,
			status = EXCLUDED.status,
			supported = EXCLUDED.supported,
			hello_retry_request = EXCLUDED.hello_retry_request,
			error_message = EXCLUDED.error_message,
			last_probed_at = EXCLUDED.last_probed_at,
			next_probe_at = NULL
	`, domainID, probe.Algorithm, probe.PQClass, probe.Status, probe.Supported,
		probe.HelloRetryRequest, probe.ErrorMessage, now)
	if err != nil {
		return fmt.Errorf("upsert domain_kex_support: %w", err)
	}

	if probe.PQClass != scanner.PQClassHybridPQ && probe.PQClass != scanner.PQClassPurePQ {
		return tx.Commit()
	}

	supportedList, err := recomputeDomainPQSummaryTx(ctx, tx, domainID, now)
	if err != nil {
		return err
	}

	// Keep the latest domain_history row synchronized with the discovered PQ algorithms.
	var histID int64
	var histStatus string
	var histFirstSeen time.Time
	var histSupported pq.StringArray
	var domLastScanned sql.NullTime
	var domEffHost string
	var domProfileID sql.NullInt64
	var domChainHash []byte

	err = tx.QueryRowContext(ctx, `
		SELECT effective_host, current_profile_id, current_chain_hash, last_scanned_at
		FROM domains WHERE id = $1
	`, domainID).Scan(&domEffHost, &domProfileID, &domChainHash, &domLastScanned)
	if err != nil {
		return fmt.Errorf("select domain for history sync: %w", err)
	}

	err = tx.QueryRowContext(ctx, `
		SELECT id, status, first_seen_at, supported_pq_kex
		FROM domain_history
		WHERE domain_id = $1
		ORDER BY last_seen_at DESC, id DESC
		LIMIT 1
	`, domainID).Scan(&histID, &histStatus, &histFirstSeen, &histSupported)

	if err == nil && histStatus == scanner.StatusOK {
		if !stringSliceEqual(histSupported, supportedList) {
			// If this history interval started during the current scan cycle (or within 24h of last baseline),
			// update it in place so staggered probes don't create noisy intermediate intervals.
			inCurrentCycle := domLastScanned.Valid && histFirstSeen.Add(time.Minute).After(domLastScanned.Time)
			if inCurrentCycle {
				_, err = tx.ExecContext(ctx, `
					UPDATE domain_history SET supported_pq_kex = $2, last_seen_at = $3 WHERE id = $1
				`, histID, pq.Array(supportedList), now)
				if err != nil {
					return fmt.Errorf("update domain_history supported_pq_kex: %w", err)
				}
			} else {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO domain_history (
						domain_id, effective_host, status, profile_id, chain_hash,
						supported_pq_kex, first_seen_at, last_seen_at, seen_count
					) VALUES ($1,$2,'ok',$3,$4,$5,$6,$6,1)
				`, domainID, domEffHost, domProfileID, domChainHash, pq.Array(supportedList), now)
				if err != nil {
					return fmt.Errorf("insert domain_history on kex change: %w", err)
				}
			}
		}
	}

	return tx.Commit()
}

func recomputeDomainPQSummaryTx(ctx context.Context, tx *sql.Tx, domainID int64, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT algorithm, pq_class, status, supported
		FROM domain_kex_support
		WHERE domain_id = $1 AND pq_class IN ('hybrid_pq', 'pure_pq')
	`, domainID)
	if err != nil {
		return nil, fmt.Errorf("query domain_kex_support: %w", err)
	}
	defer rows.Close()

	supported := []string{}
	hasHybrid := false
	hasPure := false
	totalRows := 0
	completedRows := 0
	for rows.Next() {
		var alg, pqClass, status string
		var isSup bool
		if err := rows.Scan(&alg, &pqClass, &status, &isSup); err != nil {
			return nil, err
		}
		totalRows++
		if status != scanner.ProbeStatusPending {
			completedRows++
		}
		if isSup {
			supported = append(supported, alg)
			if pqClass == scanner.PQClassHybridPQ {
				hasHybrid = true
			}
			if pqClass == scanner.PQClassPurePQ {
				hasPure = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sortPQAlgorithms(supported)
	probeStatus := scanner.ProbeStatusPending
	switch {
	case totalRows >= len(scanner.PQProbeAlgorithms) && completedRows >= len(scanner.PQProbeAlgorithms):
		probeStatus = "complete"
	case completedRows > 0:
		probeStatus = "partial"
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE domains SET
			supported_pq_kex = $2,
			has_pq_kex = $3,
			has_hybrid_pq_kex = $4,
			has_pure_pq_kex = $5,
			pq_kex_probe_status = $6,
			updated_at = $7
		WHERE id = $1
	`, domainID, pq.Array(supported), len(supported) > 0, hasHybrid, hasPure, probeStatus, now)
	if err != nil {
		return nil, fmt.Errorf("update domain PQ summary: %w", err)
	}
	return supported, nil
}

// sortPQAlgorithms orders PQ algorithm names according to canonical PQProbeAlgorithms order.
func sortPQAlgorithms(algs []string) {
	order := make(map[string]int, len(scanner.PQProbeAlgorithms))
	for i, a := range scanner.PQProbeAlgorithms {
		order[a.Name] = i
	}
	sort.Slice(algs, func(i, j int) bool {
		oi, oki := order[algs[i]]
		oj, okj := order[algs[j]]
		if oki && okj {
			return oi < oj
		}
		if oki != okj {
			return oki
		}
		return algs[i] < algs[j]
	})
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RecordScanResult persists a completed scan into tls_profiles, certificates, chains,
// domain_kex_support, domains, and change-tracked domain_history inside a single transaction.
func (r *Repository) RecordScanResult(ctx context.Context, host string, isToplist bool, publicConsent bool, res *scanner.Result, rescanInterval time.Duration, probeSpacing time.Duration) (int64, error) {
	now := time.Now().UTC()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var profileID sql.NullInt64
	var chainHash []byte
	var leafCertHash []byte

	if res.Status == scanner.StatusOK {
		// 1. Upsert deduplicated TLS profile
		var pid int64
		err = tx.QueryRowContext(ctx, `
			INSERT INTO tls_profiles (
				tls_version, cipher_suite, key_exchange, kex_pq_class,
				leaf_sig_alg, leaf_key_alg, leaf_key_bits, chain_sig_pq_class,
				hello_retry_request, alpn
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (
				tls_version, cipher_suite, key_exchange, kex_pq_class,
				leaf_sig_alg, leaf_key_alg, leaf_key_bits, chain_sig_pq_class,
				hello_retry_request, alpn
			) DO UPDATE SET tls_version = EXCLUDED.tls_version
			RETURNING id
		`, res.TLSVersion, res.CipherSuite, res.KeyExchange, res.KexPQClass,
			res.LeafSigAlg, res.LeafKeyAlg, res.LeafKeyBits, res.ChainSigPQClass,
			res.HelloRetryRequest, res.ALPN).Scan(&pid)
		if err != nil {
			return 0, fmt.Errorf("upsert tls_profile: %w", err)
		}
		profileID = sql.NullInt64{Int64: pid, Valid: true}

		// 2. Upsert deduplicated certificates & chain
		if len(res.Certificates) > 0 && len(res.ChainHash) > 0 {
			certHashes := make([][]byte, 0, len(res.Certificates))
			for _, c := range res.Certificates {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO certificates (
						cert_hash, subject_cn, issuer_cn, issuer_org,
						public_key_alg, public_key_bits, signature_alg,
						is_pq_key, is_pq_sig, san_count, not_before, not_after,
						first_seen_at, last_seen_at
					) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13)
					ON CONFLICT (cert_hash) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
				`, c.CertHash, c.SubjectCN, c.IssuerCN, c.IssuerOrg,
					c.PublicKeyAlg, c.PublicKeyBits, c.SignatureAlg,
					c.IsPQKey, c.IsPQSig, c.SANCount, c.NotBefore, c.NotAfter, now)
				if err != nil {
					return 0, fmt.Errorf("upsert certificate: %w", err)
				}
				certHashes = append(certHashes, c.CertHash)
			}

			leafCertHash = res.Certificates[0].CertHash
			chainHash = res.ChainHash
			_, err = tx.ExecContext(ctx, `
				INSERT INTO chains (
					chain_hash, leaf_cert_hash, cert_hashes, depth, chain_sig_pq_class,
					first_seen_at, last_seen_at
				) VALUES ($1,$2,$3,$4,$5,$6,$6)
				ON CONFLICT (chain_hash) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
			`, chainHash, leafCertHash, pq.ByteaArray(certHashes), len(certHashes), res.ChainSigPQClass, now)
			if err != nil {
				return 0, fmt.Errorf("upsert chain: %w", err)
			}
		}
	}

	// 3. Upsert domain row and compute next_scan_at with failure backoff
	apex := domain.ApexDomain(host)
	source := "submission"
	if isToplist {
		source = "toplist"
	}

	var domainID int64
	var prevFailures int
	err = tx.QueryRowContext(ctx, `
		SELECT id, consecutive_failures FROM domains WHERE host = $1 FOR UPDATE
	`, host).Scan(&domainID, &prevFailures)

	newFailures := 0
	var nextScan time.Time
	if res.Status == scanner.StatusOK {
		newFailures = 0
		nextScan = now.Add(rescanInterval)
	} else {
		newFailures = prevFailures + 1
		nextScan = ComputeBackoff(res.Status, newFailures, now)
	}

	if err == sql.ErrNoRows {
		isPublic := isToplist || publicConsent
		err = tx.QueryRowContext(ctx, `
			INSERT INTO domains (
				host, apex_domain, effective_host, used_www_fallback,
				is_toplist, is_public, public_consent, source,
				current_status, current_error, current_profile_id,
				current_chain_hash, current_leaf_cert_hash,
				last_scanned_at, next_scan_at, consecutive_failures, total_scans,
				created_at, updated_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,1,$14,$14)
			RETURNING id
		`, host, apex, res.EffectiveHost, res.UsedWWFallback,
			isToplist, isPublic, publicConsent, source,
			res.Status, res.ErrorMessage, profileID,
			chainHash, leafCertHash,
			now, nextScan, newFailures).Scan(&domainID)
		if err != nil {
			return 0, fmt.Errorf("insert domain: %w", err)
		}
	} else if err != nil {
		return 0, fmt.Errorf("select domain: %w", err)
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE domains SET
				effective_host = $2,
				used_www_fallback = $3,
				is_public = is_public OR $4,
				public_consent = public_consent OR $4,
				current_status = $5,
				current_error = $6,
				current_profile_id = COALESCE($7, CASE WHEN $5 = 'ok' THEN NULL ELSE current_profile_id END),
				current_chain_hash = COALESCE($8, CASE WHEN $5 = 'ok' THEN NULL ELSE current_chain_hash END),
				current_leaf_cert_hash = COALESCE($9, CASE WHEN $5 = 'ok' THEN NULL ELSE current_leaf_cert_hash END),
				last_scanned_at = $10,
				next_scan_at = $11,
				consecutive_failures = $12,
				total_scans = total_scans + 1,
				updated_at = $10
			WHERE id = $1
		`, domainID, res.EffectiveHost, res.UsedWWFallback, publicConsent,
			res.Status, res.ErrorMessage, profileID, chainHash, leafCertHash,
			now, nextScan, newFailures)
		if err != nil {
			return 0, fmt.Errorf("update domain: %w", err)
		}
	}

	// 4. Persist or schedule per-algorithm PQ key exchange probes
	supportedPQKex := []string{}
	if res.Status == scanner.StatusOK {
		if len(res.KexProbes) > 0 {
			for _, p := range res.KexProbes {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO domain_kex_support (
						domain_id, algorithm, pq_class, status, supported,
						hello_retry_request, error_message, last_probed_at, next_probe_at
					) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)
					ON CONFLICT (domain_id, algorithm) DO UPDATE SET
						pq_class = EXCLUDED.pq_class,
						status = EXCLUDED.status,
						supported = EXCLUDED.supported,
						hello_retry_request = EXCLUDED.hello_retry_request,
						error_message = EXCLUDED.error_message,
						last_probed_at = EXCLUDED.last_probed_at,
						next_probe_at = NULL
				`, domainID, p.Algorithm, p.PQClass, p.Status, p.Supported,
					p.HelloRetryRequest, p.ErrorMessage, now)
				if err != nil {
					return 0, fmt.Errorf("upsert immediate kex probe: %w", err)
				}
			}
		} else if res.TLSVersion != "TLS 1.3" {
			reason := fmt.Sprintf("server negotiated %s (TLS 1.3 required for PQ KEMs)", res.TLSVersion)
			for _, alg := range scanner.PQProbeAlgorithms {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO domain_kex_support (
						domain_id, algorithm, pq_class, status, supported,
						hello_retry_request, error_message, last_probed_at, next_probe_at
					) VALUES ($1,$2,$3,'unsupported',FALSE,FALSE,$4,$5,NULL)
					ON CONFLICT (domain_id, algorithm) DO UPDATE SET
						pq_class = EXCLUDED.pq_class,
						status = 'unsupported',
						supported = FALSE,
						hello_retry_request = FALSE,
						error_message = EXCLUDED.error_message,
						last_probed_at = EXCLUDED.last_probed_at,
						next_probe_at = NULL
				`, domainID, alg.Name, alg.PQClass, reason, now)
				if err != nil {
					return 0, fmt.Errorf("upsert non-tls13 kex support: %w", err)
				}
			}
		} else {
			if probeSpacing <= 0 {
				probeSpacing = 10 * time.Minute
			}
			pendingIdx := 1
			for _, alg := range scanner.PQProbeAlgorithms {
				if alg.Name == res.KeyExchange {
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_kex_support (
							domain_id, algorithm, pq_class, status, supported,
							hello_retry_request, error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,'supported',TRUE,$4,'',$5,NULL)
						ON CONFLICT (domain_id, algorithm) DO UPDATE SET
							pq_class = EXCLUDED.pq_class,
							status = 'supported',
							supported = TRUE,
							hello_retry_request = EXCLUDED.hello_retry_request,
							error_message = '',
							last_probed_at = EXCLUDED.last_probed_at,
							next_probe_at = NULL
					`, domainID, alg.Name, alg.PQClass, res.HelloRetryRequest, now)
					if err != nil {
						return 0, fmt.Errorf("upsert baseline-proven kex support: %w", err)
					}
				} else {
					nextAt := now.Add(time.Duration(pendingIdx) * probeSpacing)
					pendingIdx++
					// Preserve previously known supported boolean while queueing a fresh staggered probe
					// so stats do not flicker during weekly rescans.
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_kex_support (
							domain_id, algorithm, pq_class, status, supported,
							hello_retry_request, error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,'pending',FALSE,FALSE,'',NULL,$4)
						ON CONFLICT (domain_id, algorithm) DO UPDATE SET
							pq_class = EXCLUDED.pq_class,
							status = 'pending',
							next_probe_at = EXCLUDED.next_probe_at
					`, domainID, alg.Name, alg.PQClass, nextAt)
					if err != nil {
						return 0, fmt.Errorf("schedule staggered kex probe: %w", err)
					}
				}
			}
		}

		supportedPQKex, err = recomputeDomainPQSummaryTx(ctx, tx, domainID, now)
		if err != nil {
			return 0, err
		}

		// 4b. Persist or schedule classical (non-PQ) key exchange probes
		if probeSpacing <= 0 {
			probeSpacing = 10 * time.Minute
		}
		if len(res.ClassicalKexProbes) > 0 {
			for _, p := range res.ClassicalKexProbes {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO domain_kex_support (
						domain_id, algorithm, pq_class, status, supported,
						hello_retry_request, error_message, last_probed_at, next_probe_at
					) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)
					ON CONFLICT (domain_id, algorithm) DO UPDATE SET
						pq_class = EXCLUDED.pq_class,
						status = EXCLUDED.status,
						supported = EXCLUDED.supported,
						hello_retry_request = EXCLUDED.hello_retry_request,
						error_message = EXCLUDED.error_message,
						last_probed_at = EXCLUDED.last_probed_at,
						next_probe_at = NULL
				`, domainID, p.Algorithm, p.PQClass, p.Status, p.Supported,
					p.HelloRetryRequest, p.ErrorMessage, now)
				if err != nil {
					return 0, fmt.Errorf("upsert immediate classical kex probe: %w", err)
				}
			}
		} else {
			classicalIdx := len(scanner.PQProbeAlgorithms) + 1
			for _, alg := range scanner.ClassicalProbeAlgorithms {
				if alg.Name == res.KeyExchange {
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_kex_support (
							domain_id, algorithm, pq_class, status, supported,
							hello_retry_request, error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,'supported',TRUE,$4,'',$5,NULL)
						ON CONFLICT (domain_id, algorithm) DO UPDATE SET
							pq_class = EXCLUDED.pq_class,
							status = 'supported',
							supported = TRUE,
							hello_retry_request = EXCLUDED.hello_retry_request,
							error_message = '',
							last_probed_at = EXCLUDED.last_probed_at,
							next_probe_at = NULL
					`, domainID, alg.Name, alg.PQClass, res.HelloRetryRequest, now)
					if err != nil {
						return 0, fmt.Errorf("upsert baseline-proven classical kex: %w", err)
					}
				} else {
					nextAt := now.Add(time.Duration(classicalIdx) * probeSpacing)
					classicalIdx++
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_kex_support (
							domain_id, algorithm, pq_class, status, supported,
							hello_retry_request, error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,'pending',FALSE,FALSE,'',NULL,$4)
						ON CONFLICT (domain_id, algorithm) DO UPDATE SET
							pq_class = EXCLUDED.pq_class,
							status = 'pending',
							next_probe_at = EXCLUDED.next_probe_at
					`, domainID, alg.Name, alg.PQClass, nextAt)
					if err != nil {
						return 0, fmt.Errorf("schedule staggered classical kex probe: %w", err)
					}
				}
			}
		}

		// 4c. Persist or schedule cipher suite & legacy protocol probes
		if len(res.CipherProbes) > 0 {
			for _, p := range res.CipherProbes {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO domain_cipher_support (
						domain_id, cipher_suite, tls_version, category, status, supported,
						error_message, last_probed_at, next_probe_at
					) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)
					ON CONFLICT (domain_id, cipher_suite) DO UPDATE SET
						tls_version = EXCLUDED.tls_version,
						category = EXCLUDED.category,
						status = EXCLUDED.status,
						supported = EXCLUDED.supported,
						error_message = EXCLUDED.error_message,
						last_probed_at = EXCLUDED.last_probed_at,
						next_probe_at = NULL
				`, domainID, p.CipherSuite, p.TLSVersion, p.Category,
					p.Status, p.Supported, p.ErrorMessage, now)
				if err != nil {
					return 0, fmt.Errorf("upsert immediate cipher probe: %w", err)
				}
			}
		} else {
			cipherIdx := len(scanner.PQProbeAlgorithms) + len(scanner.ClassicalProbeAlgorithms) + 1
			for _, cp := range scanner.CipherProbeSuites {
				if scanner.BaselineProvesCipher(res.TLSVersion, res.CipherSuite, cp.Name) {
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_cipher_support (
							domain_id, cipher_suite, tls_version, category, status, supported,
							error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,$4,'supported',TRUE,'',$5,NULL)
						ON CONFLICT (domain_id, cipher_suite) DO UPDATE SET
							tls_version = EXCLUDED.tls_version,
							category = EXCLUDED.category,
							status = 'supported',
							supported = TRUE,
							error_message = '',
							last_probed_at = EXCLUDED.last_probed_at,
							next_probe_at = NULL
					`, domainID, cp.Name, cp.TLSVersion, cp.Category, now)
					if err != nil {
						return 0, fmt.Errorf("upsert baseline-proven cipher: %w", err)
					}
				} else if cp.TLSVersion == "TLS 1.3" && res.TLSVersion != "TLS 1.3" {
					reason := fmt.Sprintf("server negotiated %s (TLS 1.3 not supported)", res.TLSVersion)
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_cipher_support (
							domain_id, cipher_suite, tls_version, category, status, supported,
							error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,$4,'unsupported',FALSE,$5,$6,NULL)
						ON CONFLICT (domain_id, cipher_suite) DO UPDATE SET
							tls_version = EXCLUDED.tls_version,
							category = EXCLUDED.category,
							status = 'unsupported',
							supported = FALSE,
							error_message = EXCLUDED.error_message,
							last_probed_at = EXCLUDED.last_probed_at,
							next_probe_at = NULL
					`, domainID, cp.Name, cp.TLSVersion, cp.Category, reason, now)
					if err != nil {
						return 0, fmt.Errorf("upsert non-tls13 cipher support: %w", err)
					}
				} else {
					nextAt := now.Add(time.Duration(cipherIdx) * probeSpacing)
					cipherIdx++
					_, err = tx.ExecContext(ctx, `
						INSERT INTO domain_cipher_support (
							domain_id, cipher_suite, tls_version, category, status, supported,
							error_message, last_probed_at, next_probe_at
						) VALUES ($1,$2,$3,$4,'pending',FALSE,'',NULL,$5)
						ON CONFLICT (domain_id, cipher_suite) DO UPDATE SET
							tls_version = EXCLUDED.tls_version,
							category = EXCLUDED.category,
							status = 'pending',
							next_probe_at = EXCLUDED.next_probe_at
					`, domainID, cp.Name, cp.TLSVersion, cp.Category, nextAt)
					if err != nil {
						return 0, fmt.Errorf("schedule staggered cipher probe: %w", err)
					}
				}
			}
		}
	}

	// 5. Change-tracked history: extend latest interval if unchanged, else insert new row
	var histID int64
	var histEffHost, histStatus string
	var histProfileID sql.NullInt64
	var histChainHash []byte
	var histSupported pq.StringArray
	err = tx.QueryRowContext(ctx, `
		SELECT id, effective_host, status, profile_id, chain_hash, supported_pq_kex
		FROM domain_history
		WHERE domain_id = $1
		ORDER BY last_seen_at DESC, id DESC
		LIMIT 1
	`, domainID).Scan(&histID, &histEffHost, &histStatus, &histProfileID, &histChainHash, &histSupported)

	sameAsLatest := err == nil &&
		histEffHost == res.EffectiveHost &&
		histStatus == res.Status &&
		histProfileID.Valid == profileID.Valid &&
		(!histProfileID.Valid || histProfileID.Int64 == profileID.Int64) &&
		bytes.Equal(histChainHash, chainHash) &&
		stringSliceEqual(histSupported, supportedPQKex)

	if sameAsLatest {
		_, err = tx.ExecContext(ctx, `
			UPDATE domain_history SET last_seen_at = $2, seen_count = seen_count + 1 WHERE id = $1
		`, histID, now)
		if err != nil {
			return 0, fmt.Errorf("update domain_history: %w", err)
		}
	} else if err == nil || err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO domain_history (
				domain_id, effective_host, status, profile_id, chain_hash,
				supported_pq_kex, first_seen_at, last_seen_at, seen_count
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 1)
		`, domainID, res.EffectiveHost, res.Status, profileID, chainHash, pq.Array(supportedPQKex), now)
		if err != nil {
			return 0, fmt.Errorf("insert domain_history: %w", err)
		}
	} else {
		return 0, fmt.Errorf("query domain_history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return domainID, nil
}

// RefreshDailyStats snapshots today's aggregate counts for toplist and submissions.
func (r *Repository) RefreshDailyStats(ctx context.Context) error {
	for _, scope := range []struct {
		name  string
		where string
	}{
		{"toplist", "d.is_toplist = TRUE"},
		{"submissions", "d.is_toplist = FALSE"},
	} {
		// Compute per-algorithm supported counts for this scope
		algCounts := make(map[string]int, len(scanner.PQProbeAlgorithms))
		algQ := fmt.Sprintf(`
			SELECT ks.algorithm, COUNT(*)
			FROM domain_kex_support ks
			JOIN domains d ON d.id = ks.domain_id
			WHERE %s AND d.current_status = 'ok' AND ks.supported = TRUE
			  AND ks.pq_class IN ('hybrid_pq', 'pure_pq')
			GROUP BY ks.algorithm
		`, scope.where)
		if rows, err := r.db.QueryContext(ctx, algQ); err == nil {
			for rows.Next() {
				var alg string
				var cnt int
				if err := rows.Scan(&alg, &cnt); err == nil {
					algCounts[alg] = cnt
				}
			}
			rows.Close()
		}
		algJSON, _ := json.Marshal(algCounts)

		q := fmt.Sprintf(`
			INSERT INTO daily_stats (
				stat_date, scope, total_domains, scanned_domains, reachable_domains,
				pq_kex_domains, hybrid_pq_kex_domains, pure_pq_kex_domains,
				pq_sig_domains, unique_leaf_certs, unique_leaf_certs_pq_kex,
				unreachable_domains, probed_domains, pq_kex_algorithm_counts, updated_at
			)
			SELECT
				CURRENT_DATE,
				$1,
				COUNT(*),
				COUNT(*) FILTER (WHERE d.current_status != 'pending'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = TRUE),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_hybrid_pq_kex = TRUE),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pure_pq_kex = TRUE),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
				COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok'),
				COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = TRUE),
				COUNT(*) FILTER (WHERE d.current_status NOT IN ('pending', 'ok')),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.pq_kex_probe_status = 'complete'),
				$2::jsonb,
				NOW()
			FROM domains d
			LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
			WHERE %s
			ON CONFLICT (stat_date, scope) DO UPDATE SET
				total_domains = EXCLUDED.total_domains,
				scanned_domains = EXCLUDED.scanned_domains,
				reachable_domains = EXCLUDED.reachable_domains,
				pq_kex_domains = EXCLUDED.pq_kex_domains,
				hybrid_pq_kex_domains = EXCLUDED.hybrid_pq_kex_domains,
				pure_pq_kex_domains = EXCLUDED.pure_pq_kex_domains,
				pq_sig_domains = EXCLUDED.pq_sig_domains,
				unique_leaf_certs = EXCLUDED.unique_leaf_certs,
				unique_leaf_certs_pq_kex = EXCLUDED.unique_leaf_certs_pq_kex,
				unreachable_domains = EXCLUDED.unreachable_domains,
				probed_domains = EXCLUDED.probed_domains,
				pq_kex_algorithm_counts = EXCLUDED.pq_kex_algorithm_counts,
				updated_at = NOW()
		`, scope.where)
		if _, err := r.db.ExecContext(ctx, q, scope.name, string(algJSON)); err != nil {
			return err
		}
	}
	return nil
}

// GetDashboardStats computes all home page KPIs and algorithm breakdowns.
func (r *Repository) GetDashboardStats(ctx context.Context) (*DashboardStats, error) {
	stats := &DashboardStats{}

	var err error
	stats.Toplist, err = r.queryScopeSummary(ctx, "d.is_toplist = TRUE")
	if err != nil {
		return nil, err
	}
	stats.Submissions, err = r.queryScopeSummary(ctx, "d.is_toplist = FALSE")
	if err != nil {
		return nil, err
	}

	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_queue WHERE status = 'pending'`).Scan(&stats.QueuePending)
	_ = r.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM domain_kex_support ks
		JOIN domains d ON d.id = ks.domain_id
		WHERE ks.status = 'pending' AND d.current_status = 'ok' AND d.is_toplist = TRUE
	`).Scan(&stats.PendingKexProbes)
	_ = r.db.QueryRowContext(ctx, `SELECT MAX(last_scanned_at) FROM domains`).Scan(&stats.LastScanTime)

	// Per-algorithm PQ key exchange support breakdown (independent percentages per probed algorithm)
	stats.PQAlgorithmSupport, err = r.queryPQAlgorithmSupport(ctx)
	if err != nil {
		return nil, err
	}

	// Per-algorithm classical (non-PQ) key exchange support breakdown
	stats.ClassicalKexSupport, err = r.queryClassicalKexSupport(ctx)
	if err != nil {
		return nil, err
	}

	// Per-cipher-suite & legacy protocol support breakdown
	stats.CipherSuiteSupport, err = r.queryCipherSuiteSupport(ctx)
	if err != nil {
		return nil, err
	}

	// Mutually exclusive PQ algorithm combinations across fully probed reachable toplist domains
	stats.PQCombinations, err = r.queryPQCombinations(ctx, stats.Toplist.ProbedDomains)
	if err != nil {
		return nil, err
	}

	// NSA CNSA 2.0 TLS 1.3 readiness breakdown across reachable toplist domains
	stats.CNSAReadiness, err = r.queryCNSAReadiness(ctx, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// USG / NIST Dec 30, 2026 accelerated transition readiness & 2027 exposure matrix
	stats.NISTTransitionReadiness, stats.NISTExposureMatrix, err = r.queryNISTTransitionReadiness(ctx, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// Certificate authority leaf & intermediate <384-bit ECC breakdown
	stats.CATransitionBreakdown, err = r.queryCATransitionBreakdown(ctx)
	if err != nil {
		return nil, err
	}

	// Default negotiated key exchange breakdown (baseline handshake)
	stats.KeyExchanges, err = r.queryBreakdown(ctx, `
		SELECT p.key_exchange, p.kex_pq_class, COUNT(*), COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		GROUP BY p.key_exchange, p.kex_pq_class
		ORDER BY COUNT(*) DESC
	`, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// Negotiated cipher suite breakdown (baseline handshake)
	stats.CipherSuites, err = r.queryBreakdown(ctx, `
		SELECT p.cipher_suite,
		       CASE WHEN p.tls_version = 'TLS 1.3' AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384' THEN 'cnsa2' ELSE '' END,
		       COUNT(*),
		       COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok' AND p.cipher_suite != ''
		GROUP BY p.cipher_suite, CASE WHEN p.tls_version = 'TLS 1.3' AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384' THEN 'cnsa2' ELSE '' END
		ORDER BY COUNT(*) DESC
		LIMIT 10
	`, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// Leaf signature algorithm breakdown
	stats.LeafSignatures, err = r.queryBreakdown(ctx, `
		SELECT p.leaf_sig_alg, p.chain_sig_pq_class, COUNT(*), COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok' AND p.leaf_sig_alg != ''
		GROUP BY p.leaf_sig_alg, p.chain_sig_pq_class
		ORDER BY COUNT(*) DESC
	`, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// Leaf public key breakdown
	stats.LeafPublicKeys, err = r.queryBreakdown(ctx, `
		SELECT p.leaf_key_alg, '', COUNT(*), COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok' AND p.leaf_key_alg != ''
		GROUP BY p.leaf_key_alg
		ORDER BY COUNT(*) DESC
		LIMIT 10
	`, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}
	for i := range stats.LeafPublicKeys {
		stats.LeafPublicKeys[i].PQClass = scanner.ClassifyCertKeyNISTStatus(stats.LeafPublicKeys[i].Label, 0, false)
	}

	// TLS versions breakdown
	stats.TLSVersions, err = r.queryBreakdown(ctx, `
		SELECT p.tls_version, '', COUNT(*), COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		GROUP BY p.tls_version
		ORDER BY COUNT(*) DESC
	`, stats.Toplist.ReachableDomains, stats.Toplist.UniqueLeafCerts)
	if err != nil {
		return nil, err
	}

	// Unreachable / error breakdown
	stats.ErrorBreakdown, err = r.queryBreakdown(ctx, `
		SELECT d.current_status, '', COUNT(*), 0
		FROM domains d
		WHERE d.is_toplist = TRUE AND d.current_status NOT IN ('pending', 'ok')
		GROUP BY d.current_status
		ORDER BY COUNT(*) DESC
	`, stats.Toplist.UnreachableDomains, 0)
	if err != nil {
		return nil, err
	}

	// Top shared leaf certificates (to highlight over-representation / shared hosting)
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.cert_hash, c.subject_cn, c.issuer_org, c.signature_alg, c.public_key_alg, c.san_count, COUNT(*) AS cnt
		FROM domains d
		JOIN certificates c ON c.cert_hash = d.current_leaf_cert_hash
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		GROUP BY c.cert_hash, c.subject_cn, c.issuer_org, c.signature_alg, c.public_key_alg, c.san_count
		HAVING COUNT(*) > 1
		ORDER BY cnt DESC
		LIMIT 10
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h []byte
		var s SharedCertSummary
		if err := rows.Scan(&h, &s.SubjectCN, &s.IssuerOrg, &s.SignatureAlg, &s.PublicKeyAlg, &s.SANCount, &s.DomainCount); err != nil {
			return nil, err
		}
		s.CertHashHex = hex.EncodeToString(h)[:16]
		stats.TopSharedCerts = append(stats.TopSharedCerts, s)
	}

	return stats, nil
}

func (r *Repository) queryPQAlgorithmSupport(ctx context.Context) ([]AlgorithmSupportRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			ks.algorithm,
			ks.pq_class,
			COUNT(*) FILTER (WHERE ks.status = 'supported' AND ks.supported = TRUE),
			COUNT(*) FILTER (WHERE ks.status IN ('supported', 'unsupported')),
			COUNT(*) FILTER (WHERE ks.status = 'pending'),
			COUNT(*) FILTER (WHERE ks.status = 'error'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE ks.status = 'supported' AND ks.supported = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE ks.status IN ('supported', 'unsupported'))
		FROM domain_kex_support ks
		JOIN domains d ON d.id = ks.domain_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		  AND ks.pq_class IN ('hybrid_pq', 'pure_pq')
		GROUP BY ks.algorithm, ks.pq_class
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byAlg := make(map[string]AlgorithmSupportRow, len(scanner.PQProbeAlgorithms))
	for rows.Next() {
		var row AlgorithmSupportRow
		if err := rows.Scan(
			&row.Algorithm, &row.PQClass,
			&row.SupportedCount, &row.ProbedCount, &row.PendingCount, &row.ErrorCount,
			&row.UniqueCerts, &row.ProbedCerts,
		); err != nil {
			return nil, err
		}
		if row.ProbedCount > 0 {
			row.SupportPct = float64(row.SupportedCount) * 100.0 / float64(row.ProbedCount)
		}
		if row.ProbedCerts > 0 {
			row.CertSupportPct = float64(row.UniqueCerts) * 100.0 / float64(row.ProbedCerts)
		}
		byAlg[row.Algorithm] = row
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]AlgorithmSupportRow, 0, len(scanner.PQProbeAlgorithms))
	for _, alg := range scanner.PQProbeAlgorithms {
		if row, ok := byAlg[alg.Name]; ok {
			out = append(out, row)
		} else {
			out = append(out, AlgorithmSupportRow{
				Algorithm: alg.Name,
				PQClass:   alg.PQClass,
			})
		}
	}
	return out, nil
}

func (r *Repository) queryClassicalKexSupport(ctx context.Context) ([]AlgorithmSupportRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			ks.algorithm,
			ks.pq_class,
			COUNT(*) FILTER (WHERE ks.status = 'supported' AND ks.supported = TRUE),
			COUNT(*) FILTER (WHERE ks.status IN ('supported', 'unsupported')),
			COUNT(*) FILTER (WHERE ks.status = 'pending'),
			COUNT(*) FILTER (WHERE ks.status = 'error'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE ks.status = 'supported' AND ks.supported = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE ks.status IN ('supported', 'unsupported'))
		FROM domain_kex_support ks
		JOIN domains d ON d.id = ks.domain_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		  AND ks.pq_class = 'classical'
		GROUP BY ks.algorithm, ks.pq_class
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byAlg := make(map[string]AlgorithmSupportRow, len(scanner.ClassicalProbeAlgorithms))
	anyProbed := false
	for rows.Next() {
		var row AlgorithmSupportRow
		if err := rows.Scan(
			&row.Algorithm, &row.PQClass,
			&row.SupportedCount, &row.ProbedCount, &row.PendingCount, &row.ErrorCount,
			&row.UniqueCerts, &row.ProbedCerts,
		); err != nil {
			return nil, err
		}
		if row.ProbedCount > 0 {
			anyProbed = true
			row.SupportPct = float64(row.SupportedCount) * 100.0 / float64(row.ProbedCount)
		}
		if row.ProbedCerts > 0 {
			row.CertSupportPct = float64(row.UniqueCerts) * 100.0 / float64(row.ProbedCerts)
		}
		byAlg[row.Algorithm] = row
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !anyProbed {
		return nil, nil
	}

	out := make([]AlgorithmSupportRow, 0, len(scanner.ClassicalProbeAlgorithms))
	for _, alg := range scanner.ClassicalProbeAlgorithms {
		if row, ok := byAlg[alg.Name]; ok {
			out = append(out, row)
		} else {
			out = append(out, AlgorithmSupportRow{
				Algorithm: alg.Name,
				PQClass:   alg.PQClass,
			})
		}
	}
	return out, nil
}

func (r *Repository) queryCipherSuiteSupport(ctx context.Context) ([]CipherSupportRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			cs.cipher_suite,
			cs.tls_version,
			cs.category,
			COUNT(*) FILTER (WHERE cs.status = 'supported' AND cs.supported = TRUE),
			COUNT(*) FILTER (WHERE cs.status IN ('supported', 'unsupported')),
			COUNT(*) FILTER (WHERE cs.status = 'pending'),
			COUNT(*) FILTER (WHERE cs.status = 'error'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE cs.status = 'supported' AND cs.supported = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE cs.status IN ('supported', 'unsupported'))
		FROM domain_cipher_support cs
		JOIN domains d ON d.id = cs.domain_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		GROUP BY cs.cipher_suite, cs.tls_version, cs.category
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byCipher := make(map[string]CipherSupportRow, len(scanner.CipherProbeSuites))
	anyProbed := false
	for rows.Next() {
		var row CipherSupportRow
		if err := rows.Scan(
			&row.CipherSuite, &row.TLSVersion, &row.Category,
			&row.SupportedCount, &row.ProbedCount, &row.PendingCount, &row.ErrorCount,
			&row.UniqueCerts, &row.ProbedCerts,
		); err != nil {
			return nil, err
		}
		if row.ProbedCount > 0 {
			anyProbed = true
			row.SupportPct = float64(row.SupportedCount) * 100.0 / float64(row.ProbedCount)
		}
		if row.ProbedCerts > 0 {
			row.CertSupportPct = float64(row.UniqueCerts) * 100.0 / float64(row.ProbedCerts)
		}
		byCipher[row.CipherSuite] = row
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !anyProbed {
		return nil, nil
	}

	out := make([]CipherSupportRow, 0, len(scanner.CipherProbeSuites))
	for _, cp := range scanner.CipherProbeSuites {
		if row, ok := byCipher[cp.Name]; ok {
			out = append(out, row)
		} else {
			out = append(out, CipherSupportRow{
				CipherSuite: cp.Name,
				TLSVersion:  cp.TLSVersion,
				Category:    cp.Category,
			})
		}
	}
	return out, nil
}

func (r *Repository) queryPQCombinations(ctx context.Context, totalProbed int) ([]KexCombinationRow, error) {
	if totalProbed <= 0 {
		return nil, nil
	}
	var totalProbedCerts int
	_ = r.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok' AND d.pq_kex_probe_status = 'complete'
	`).Scan(&totalProbedCerts)

	rows, err := r.db.QueryContext(ctx, `
		SELECT d.supported_pq_kex, COUNT(*) AS cnt, COUNT(DISTINCT d.current_leaf_cert_hash)
		FROM domains d
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok' AND d.pq_kex_probe_status = 'complete'
		GROUP BY d.supported_pq_kex
		ORDER BY cnt DESC, cardinality(d.supported_pq_kex) DESC
		LIMIT 12
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KexCombinationRow
	for rows.Next() {
		var algs pq.StringArray
		var row KexCombinationRow
		if err := rows.Scan(&algs, &row.Count, &row.UniqueCerts); err != nil {
			return nil, err
		}
		row.Algorithms = []string(algs)
		if len(row.Algorithms) == 0 {
			row.Label = "None (Classical / Legacy only)"
		} else {
			row.Label = strings.Join(row.Algorithms, " + ")
		}
		row.Percent = float64(row.Count) * 100.0 / float64(totalProbed)
		if totalProbedCerts > 0 {
			row.CertPct = float64(row.UniqueCerts) * 100.0 / float64(totalProbedCerts)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

type cnsaCounts struct {
	TLS13Domains    int
	TLS13Certs      int
	CipherDomains   int
	CipherCerts     int
	KexDomains      int
	KexCerts        int
	SigDomains      int
	SigCerts        int
	AllDomains      int
	AllCerts        int
}

func buildCNSAReadinessRows(c cnsaCounts, totalDomains, totalCerts int) []CNSACriterionRow {
	makeRow := func(key, req, allowed string, doms, certs int) CNSACriterionRow {
		row := CNSACriterionRow{
			Key:         key,
			Requirement: req,
			Allowed:     allowed,
			DomainCount: doms,
			UniqueCerts: certs,
		}
		if totalDomains > 0 {
			row.DomainPct = float64(doms) * 100.0 / float64(totalDomains)
		}
		if totalCerts > 0 {
			row.CertPct = float64(certs) * 100.0 / float64(totalCerts)
		}
		return row
	}
	return []CNSACriterionRow{
		makeRow("tls13", "Protocol Version", "TLS 1.3", c.TLS13Domains, c.TLS13Certs),
		makeRow("cipher", "Negotiated Cipher Suite", "TLS_AES_256_GCM_SHA384", c.CipherDomains, c.CipherCerts),
		makeRow("kex", "Key Exchange (KEM)", "ML-KEM-1024", c.KexDomains, c.KexCerts),
		makeRow("sig", "Leaf Certificate Signature & Key", "ML-DSA-87", c.SigDomains, c.SigCerts),
		makeRow("all", "All CNSA 2.0 Criteria Observed", "TLS 1.3 + AES-256-GCM + ML-KEM-1024 + ML-DSA-87", c.AllDomains, c.AllCerts),
	}
}

func (r *Repository) queryCNSAReadiness(ctx context.Context, totalDomains, totalCerts int) ([]CNSACriterionRow, error) {
	if totalDomains <= 0 {
		return nil, nil
	}
	var c cnsaCounts
	err := r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE p.tls_version = 'TLS 1.3'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE p.tls_version = 'TLS 1.3'),
			COUNT(*) FILTER (WHERE p.tls_version = 'TLS 1.3' AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE p.tls_version = 'TLS 1.3' AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384'),
			COUNT(*) FILTER (WHERE 'ML-KEM-1024' = ANY(d.supported_pq_kex)),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE 'ML-KEM-1024' = ANY(d.supported_pq_kex)),
			COUNT(*) FILTER (WHERE p.leaf_sig_alg = 'ML-DSA-87' AND p.leaf_key_alg = 'ML-DSA-87'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE p.leaf_sig_alg = 'ML-DSA-87' AND p.leaf_key_alg = 'ML-DSA-87'),
			COUNT(*) FILTER (
				WHERE p.tls_version = 'TLS 1.3'
				  AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384'
				  AND 'ML-KEM-1024' = ANY(d.supported_pq_kex)
				  AND p.leaf_sig_alg = 'ML-DSA-87'
				  AND p.leaf_key_alg = 'ML-DSA-87'
			),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (
				WHERE p.tls_version = 'TLS 1.3'
				  AND p.cipher_suite = 'TLS_AES_256_GCM_SHA384'
				  AND 'ML-KEM-1024' = ANY(d.supported_pq_kex)
				  AND p.leaf_sig_alg = 'ML-DSA-87'
				  AND p.leaf_key_alg = 'ML-DSA-87'
			)
		FROM domains d
		JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
	`).Scan(
		&c.TLS13Domains, &c.TLS13Certs,
		&c.CipherDomains, &c.CipherCerts,
		&c.KexDomains, &c.KexCerts,
		&c.SigDomains, &c.SigCerts,
		&c.AllDomains, &c.AllCerts,
	)
	if err != nil {
		return nil, err
	}
	return buildCNSAReadinessRows(c, totalDomains, totalCerts), nil
}

func (r *Repository) queryScopeSummary(ctx context.Context, whereClause string) (ScopeSummary, error) {
	var s ScopeSummary
	q := fmt.Sprintf(`
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE d.current_status != 'pending'),
			COUNT(*) FILTER (WHERE d.current_status = 'pending'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok'),
			COUNT(*) FILTER (WHERE d.current_status NOT IN ('pending', 'ok')),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.pq_kex_probe_status = 'complete'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.pq_kex_probe_status = 'partial'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = TRUE),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_hybrid_pq_kex = TRUE),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pure_pq_kex = TRUE),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_hybrid_pq_kex = TRUE AND d.has_pure_pq_kex = TRUE),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = FALSE AND p.kex_pq_class = 'classical'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = FALSE AND p.kex_pq_class = 'legacy'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.used_www_fallback = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
			COUNT(DISTINCT d.apex_domain) FILTER (WHERE d.current_status = 'ok'),
			COUNT(DISTINCT d.apex_domain) FILTER (WHERE d.current_status = 'ok' AND d.has_pq_kex = TRUE)
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE %s
	`, whereClause)

	err := r.db.QueryRowContext(ctx, q).Scan(
		&s.TotalDomains, &s.ScannedDomains, &s.PendingDomains,
		&s.ReachableDomains, &s.UnreachableDomains,
		&s.ProbedDomains, &s.PartialProbeDomains,
		&s.PQKexDomains, &s.HybridPQKexDomains, &s.PurePQKexDomains, &s.BothHybridAndPure,
		&s.ClassicalKex, &s.LegacyKex,
		&s.PQSigDomains, &s.WWFallbackDomains,
		&s.UniqueLeafCerts, &s.UniqueCertsPQKex, &s.UniqueCertsPQSig,
		&s.UniqueApexes, &s.UniqueApexesPQKex,
	)
	if err != nil {
		return s, err
	}
	if s.ReachableDomains > 0 {
		s.PQKexPct = float64(s.PQKexDomains) * 100.0 / float64(s.ReachableDomains)
		s.PQSigPct = float64(s.PQSigDomains) * 100.0 / float64(s.ReachableDomains)
	}
	if s.ScannedDomains > 0 {
		s.ReachablePct = float64(s.ReachableDomains) * 100.0 / float64(s.ScannedDomains)
	}
	if s.UniqueLeafCerts > 0 {
		s.UniqueCertPQKexPct = float64(s.UniqueCertsPQKex) * 100.0 / float64(s.UniqueLeafCerts)
	}
	if s.UniqueApexes > 0 {
		s.UniqueApexPQKexPct = float64(s.UniqueApexesPQKex) * 100.0 / float64(s.UniqueApexes)
	}
	return s, nil
}

func (r *Repository) queryBreakdown(ctx context.Context, query string, totalDomains, totalCerts int) ([]BreakdownRow, error) {
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BreakdownRow
	for rows.Next() {
		var b BreakdownRow
		if err := rows.Scan(&b.Label, &b.PQClass, &b.Count, &b.UniqueCert); err != nil {
			return nil, err
		}
		if totalDomains > 0 {
			b.Percent = float64(b.Count) * 100.0 / float64(totalDomains)
		}
		if totalCerts > 0 {
			b.CertPct = float64(b.UniqueCert) * 100.0 / float64(totalCerts)
		}
		out = append(out, b)
	}
	return out, nil
}

// BrowseDomains returns paginated public domains observed supporting post-quantum
// cryptography, separated into key exchange ("kex", default) and certificate
// signatures ("sig") views.
func (r *Repository) BrowseDomains(ctx context.Context, f DomainListFilter) (*DomainListResult, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 100 {
		f.PageSize = 50
	}
	if f.View != "sig" {
		f.View = "kex"
	}

	where := []string{"d.is_public = TRUE", "d.current_status = 'ok'"}
	args := []any{}
	argIdx := 1

	if f.View == "sig" {
		where = append(where, "p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')")
	} else {
		where = append(where, "d.has_pq_kex = TRUE")
		switch f.KexClass {
		case "hybrid_pq":
			where = append(where, "d.has_hybrid_pq_kex = TRUE")
		case "pure_pq":
			where = append(where, "d.has_pure_pq_kex = TRUE")
		}
		if f.PQAlgorithm != "" {
			where = append(where, fmt.Sprintf("$%d = ANY(d.supported_pq_kex)", argIdx))
			args = append(args, f.PQAlgorithm)
			argIdx++
		}
	}

	if q := strings.TrimSpace(strings.ToLower(f.Query)); q != "" {
		where = append(where, fmt.Sprintf("(d.host LIKE $%d OR d.effective_host LIKE $%d)", argIdx, argIdx))
		args = append(args, "%"+q+"%")
		argIdx++
	}
	switch f.Source {
	case "toplist":
		where = append(where, "d.is_toplist = TRUE")
	case "submission":
		where = append(where, "d.is_toplist = FALSE")
	}

	whereSQL := strings.Join(where, " AND ")

	var total int
	countQ := fmt.Sprintf(`
		SELECT COUNT(*)
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE %s
	`, whereSQL)
	if err := r.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, err
	}

	offset := (f.Page - 1) * f.PageSize
	listQ := fmt.Sprintf(`
		SELECT
			d.host, d.effective_host, d.used_www_fallback, d.is_toplist, d.toplist_rank,
			d.current_status,
			COALESCE(p.tls_version, ''), COALESCE(p.key_exchange, ''), COALESCE(p.kex_pq_class, ''),
			d.supported_pq_kex, d.pq_kex_probe_status,
			COALESCE(p.leaf_sig_alg, ''), COALESCE(p.leaf_key_alg, ''), COALESCE(p.chain_sig_pq_class, ''),
			COALESCE(c.issuer_org, ''), d.last_scanned_at
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		LEFT JOIN certificates c ON c.cert_hash = d.current_leaf_cert_hash
		WHERE %s
		ORDER BY
			d.is_toplist DESC,
			d.toplist_rank ASC NULLS LAST,
			d.host ASC
		LIMIT $%d OFFSET $%d
	`, whereSQL, argIdx, argIdx+1)
	args = append(args, f.PageSize, offset)

	rows, err := r.db.QueryContext(ctx, listQ, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []DomainListItem
	for rows.Next() {
		var it DomainListItem
		var sup pq.StringArray
		if err := rows.Scan(
			&it.Host, &it.EffectiveHost, &it.UsedWWFallback, &it.IsToplist, &it.ToplistRank,
			&it.CurrentStatus,
			&it.TLSVersion, &it.KeyExchange, &it.KexPQClass,
			&sup, &it.PQProbeStatus,
			&it.LeafSigAlg, &it.LeafKeyAlg, &it.ChainSigPQClass,
			&it.IssuerOrg, &it.LastScannedAt,
		); err != nil {
			return nil, err
		}
		it.SupportedPQKex = []string(sup)
		items = append(items, it)
	}

	totalPages := (total + f.PageSize - 1) / f.PageSize
	if totalPages < 1 {
		totalPages = 1
	}

	return &DomainListResult{
		Items:      items,
		TotalCount: total,
		Page:       f.Page,
		PageSize:   f.PageSize,
		TotalPages: totalPages,
	}, nil
}

// GetDomainDetail fetches a domain's latest TLS state, per-algorithm PQ support, certificate chain, and history.
func (r *Repository) GetDomainDetail(ctx context.Context, host string) (*DomainDetail, error) {
	d := &DomainDetail{}
	var chainHash, leafHash []byte
	var sup pq.StringArray
	err := r.db.QueryRowContext(ctx, `
		SELECT
			d.id, d.host, d.apex_domain, d.effective_host, d.used_www_fallback,
			d.is_toplist, d.toplist_rank, d.is_public, d.public_consent, d.source,
			d.current_status, d.current_error,
			COALESCE(p.tls_version, ''), COALESCE(p.cipher_suite, ''),
			COALESCE(p.key_exchange, ''), COALESCE(p.kex_pq_class, ''),
			d.supported_pq_kex, d.has_pq_kex, d.has_hybrid_pq_kex, d.has_pure_pq_kex, d.pq_kex_probe_status,
			COALESCE(p.leaf_sig_alg, ''), COALESCE(p.leaf_key_alg, ''), COALESCE(p.leaf_key_bits, 0),
			COALESCE(p.chain_sig_pq_class, ''), COALESCE(p.hello_retry_request, FALSE), COALESCE(p.alpn, ''),
			d.current_chain_hash, d.current_leaf_cert_hash,
			d.last_scanned_at, d.next_scan_at, d.consecutive_failures, d.total_scans
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE d.host = $1
	`, host).Scan(
		&d.ID, &d.Host, &d.ApexDomain, &d.EffectiveHost, &d.UsedWWFallback,
		&d.IsToplist, &d.ToplistRank, &d.IsPublic, &d.PublicConsent, &d.Source,
		&d.CurrentStatus, &d.CurrentError,
		&d.TLSVersion, &d.CipherSuite,
		&d.KeyExchange, &d.KexPQClass,
		&sup, &d.HasPQKex, &d.HasHybridPQKex, &d.HasPurePQKex, &d.PQProbeStatus,
		&d.LeafSigAlg, &d.LeafKeyAlg, &d.LeafKeyBits,
		&d.ChainSigPQClass, &d.HelloRetryRequest, &d.ALPN,
		&chainHash, &leafHash,
		&d.LastScannedAt, &d.NextScanAt, &d.ConsecutiveFailures, &d.TotalScans,
	)
	if err != nil {
		return nil, err
	}
	d.SupportedPQKex = []string(sup)

	// Load per-algorithm PQ and classical key exchange support matrices in canonical order
	if kRows, err := r.db.QueryContext(ctx, `
		SELECT algorithm, pq_class, status, supported, hello_retry_request, error_message, last_probed_at, next_probe_at
		FROM domain_kex_support
		WHERE domain_id = $1
	`, d.ID); err == nil {
		byAlg := make(map[string]DomainKexSupport, len(scanner.PQProbeAlgorithms)+len(scanner.ClassicalProbeAlgorithms))
		hasPQRow := false
		hasClassicalRow := false
		for kRows.Next() {
			var ks DomainKexSupport
			if err := kRows.Scan(&ks.Algorithm, &ks.PQClass, &ks.Status, &ks.Supported, &ks.HelloRetryRequest, &ks.ErrorMessage, &ks.LastProbedAt, &ks.NextProbeAt); err == nil {
				byAlg[ks.Algorithm] = ks
				if ks.PQClass == scanner.PQClassClassical {
					hasClassicalRow = true
				} else {
					hasPQRow = true
				}
			}
		}
		kRows.Close()
		if hasPQRow {
			for _, alg := range scanner.PQProbeAlgorithms {
				if ks, ok := byAlg[alg.Name]; ok {
					d.KexSupport = append(d.KexSupport, ks)
				} else {
					d.KexSupport = append(d.KexSupport, DomainKexSupport{
						Algorithm: alg.Name,
						PQClass:   alg.PQClass,
						Status:    scanner.ProbeStatusPending,
					})
				}
			}
		}
		if hasClassicalRow {
			for _, alg := range scanner.ClassicalProbeAlgorithms {
				if ks, ok := byAlg[alg.Name]; ok {
					d.ClassicalKexSupport = append(d.ClassicalKexSupport, ks)
				} else {
					d.ClassicalKexSupport = append(d.ClassicalKexSupport, DomainKexSupport{
						Algorithm: alg.Name,
						PQClass:   alg.PQClass,
						Status:    scanner.ProbeStatusPending,
					})
				}
			}
		}
	}

	// Load per-cipher-suite & legacy protocol support matrix in canonical order
	if cRows, err := r.db.QueryContext(ctx, `
		SELECT cipher_suite, tls_version, category, status, supported, error_message, last_probed_at, next_probe_at
		FROM domain_cipher_support
		WHERE domain_id = $1
	`, d.ID); err == nil {
		byCipher := make(map[string]DomainCipherSupport, len(scanner.CipherProbeSuites))
		for cRows.Next() {
			var cs DomainCipherSupport
			if err := cRows.Scan(&cs.CipherSuite, &cs.TLSVersion, &cs.Category, &cs.Status, &cs.Supported, &cs.ErrorMessage, &cs.LastProbedAt, &cs.NextProbeAt); err == nil {
				byCipher[cs.CipherSuite] = cs
			}
		}
		cRows.Close()
		if len(byCipher) > 0 {
			for _, cp := range scanner.CipherProbeSuites {
				if cs, ok := byCipher[cp.Name]; ok {
					d.CipherSupport = append(d.CipherSupport, cs)
				} else {
					d.CipherSupport = append(d.CipherSupport, DomainCipherSupport{
						CipherSuite: cp.Name,
						TLSVersion:  cp.TLSVersion,
						Category:    cp.Category,
						Status:      scanner.ProbeStatusPending,
					})
				}
			}
		}
	}

	if len(leafHash) > 0 {
		_ = r.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM domains WHERE current_leaf_cert_hash = $1 AND current_status = 'ok'
		`, leafHash).Scan(&d.SharedCertCount)
	}

	// Load presented certificate chain in order
	if len(chainHash) > 0 {
		var certHashes pq.ByteaArray
		if err := r.db.QueryRowContext(ctx, `SELECT cert_hashes FROM chains WHERE chain_hash = $1`, chainHash).Scan(&certHashes); err == nil {
			for i, ch := range certHashes {
				var c CertDetail
				err := r.db.QueryRowContext(ctx, `
					SELECT subject_cn, issuer_cn, issuer_org, public_key_alg, public_key_bits,
					       signature_alg, is_pq_key, is_pq_sig, san_count, not_before, not_after
					FROM certificates WHERE cert_hash = $1
				`, ch).Scan(
					&c.SubjectCN, &c.IssuerCN, &c.IssuerOrg, &c.PublicKeyAlg, &c.PublicKeyBits,
					&c.SignatureAlg, &c.IsPQKey, &c.IsPQSig, &c.SANCount, &c.NotBefore, &c.NotAfter,
				)
				if err == nil {
					c.Position = i
					c.CertHashHex = hex.EncodeToString(ch)
					d.Certificates = append(d.Certificates, c)
				}
			}
		}
	}

	// Load change-tracked history timeline
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			h.effective_host, h.status,
			COALESCE(p.tls_version, ''), COALESCE(p.cipher_suite, ''),
			COALESCE(p.key_exchange, ''), COALESCE(p.kex_pq_class, ''),
			h.supported_pq_kex,
			COALESCE(p.leaf_sig_alg, ''), COALESCE(p.leaf_key_alg, ''), COALESCE(p.chain_sig_pq_class, ''),
			h.first_seen_at, h.last_seen_at, h.seen_count
		FROM domain_history h
		LEFT JOIN tls_profiles p ON p.id = h.profile_id
		WHERE h.domain_id = $1
		ORDER BY h.last_seen_at DESC, h.id DESC
		LIMIT 50
	`, d.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hi DomainHistoryItem
		var hSup pq.StringArray
		if err := rows.Scan(
			&hi.EffectiveHost, &hi.Status,
			&hi.TLSVersion, &hi.CipherSuite,
			&hi.KeyExchange, &hi.KexPQClass,
			&hSup,
			&hi.LeafSigAlg, &hi.LeafKeyAlg, &hi.ChainSigPQClass,
			&hi.FirstSeenAt, &hi.LastSeenAt, &hi.SeenCount,
		); err != nil {
			return nil, err
		}
		hi.SupportedPQKex = []string(hSup)
		d.History = append(d.History, hi)
	}

	d.Transition = ComputeDomainTransitionSummary(d)

	return d, nil
}
