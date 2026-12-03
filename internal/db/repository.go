package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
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

// DueDomain represents a domain scheduled for background scanning.
type DueDomain struct {
	ID   int64
	Host string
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

// ScopeSummary holds aggregate KPIs for a survey scope (toplist or submissions).
type ScopeSummary struct {
	TotalDomains       int
	ScannedDomains     int
	PendingDomains     int
	ReachableDomains   int
	UnreachableDomains int
	PQKexDomains       int
	HybridPQKexDomains int
	PurePQKexDomains   int
	ClassicalKex       int
	LegacyKex          int
	PQSigDomains       int
	WWFallbackDomains  int
	UniqueLeafCerts    int
	UniqueCertsPQKex   int
	UniqueCertsPQSig   int
	UniqueApexes       int
	UniqueApexesPQKex  int
	PQKexPct           float64
	PQSigPct           float64
	UniqueCertPQKexPct float64
	UniqueApexPQKexPct float64
	ReachablePct       float64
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

// DashboardStats holds all aggregations rendered on the home dashboard.
type DashboardStats struct {
	Toplist          ScopeSummary
	Submissions      ScopeSummary
	KeyExchanges     []BreakdownRow
	LeafSignatures   []BreakdownRow
	LeafPublicKeys   []BreakdownRow
	TLSVersions      []BreakdownRow
	ErrorBreakdown   []BreakdownRow
	TopSharedCerts   []SharedCertSummary
	QueuePending     int
	LastScanTime     sql.NullTime
}

// DomainListFilter filters the public browse directory.
type DomainListFilter struct {
	Query      string
	KexClass   string
	SigPQ      string
	TLSVersion string
	Status     string
	Source     string
	Page       int
	PageSize   int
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
	Certificates        []CertDetail
	History             []DomainHistoryItem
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

// RecordScanResult persists a completed scan into tls_profiles, certificates, chains,
// domains, and change-tracked domain_history inside a single transaction.
func (r *Repository) RecordScanResult(ctx context.Context, host string, isToplist bool, publicConsent bool, res *scanner.Result, rescanInterval time.Duration) (int64, error) {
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

	// 4. Change-tracked history: extend latest interval if unchanged, else insert new row
	var histID int64
	var histEffHost, histStatus string
	var histProfileID sql.NullInt64
	var histChainHash []byte
	err = tx.QueryRowContext(ctx, `
		SELECT id, effective_host, status, profile_id, chain_hash
		FROM domain_history
		WHERE domain_id = $1
		ORDER BY last_seen_at DESC, id DESC
		LIMIT 1
	`, domainID).Scan(&histID, &histEffHost, &histStatus, &histProfileID, &histChainHash)

	sameAsLatest := err == nil &&
		histEffHost == res.EffectiveHost &&
		histStatus == res.Status &&
		histProfileID.Valid == profileID.Valid &&
		(!histProfileID.Valid || histProfileID.Int64 == profileID.Int64) &&
		bytes.Equal(histChainHash, chainHash)

	if sameAsLatest {
		_, err = tx.ExecContext(ctx, `
			UPDATE domain_history SET last_seen_at = $2, seen_count = seen_count + 1 WHERE id = $1
		`, histID, now)
		if err != nil {
			return 0, fmt.Errorf("update domain_history: %w", err)
		}
	} else if err == nil || err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO domain_history (domain_id, effective_host, status, profile_id, chain_hash, first_seen_at, last_seen_at, seen_count)
			VALUES ($1, $2, $3, $4, $5, $6, $6, 1)
		`, domainID, res.EffectiveHost, res.Status, profileID, chainHash, now)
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
		q := fmt.Sprintf(`
			INSERT INTO daily_stats (
				stat_date, scope, total_domains, scanned_domains, reachable_domains,
				pq_kex_domains, hybrid_pq_kex_domains, pure_pq_kex_domains,
				pq_sig_domains, unique_leaf_certs, unique_leaf_certs_pq_kex, unreachable_domains, updated_at
			)
			SELECT
				CURRENT_DATE,
				$1,
				COUNT(*),
				COUNT(*) FILTER (WHERE d.current_status != 'pending'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class IN ('hybrid_pq', 'pure_pq')),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'hybrid_pq'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'pure_pq'),
				COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
				COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok'),
				COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class IN ('hybrid_pq', 'pure_pq')),
				COUNT(*) FILTER (WHERE d.current_status NOT IN ('pending', 'ok')),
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
				updated_at = NOW()
		`, scope.where)
		if _, err := r.db.ExecContext(ctx, q, scope.name); err != nil {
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
	_ = r.db.QueryRowContext(ctx, `SELECT MAX(last_scanned_at) FROM domains`).Scan(&stats.LastScanTime)

	// Key exchange breakdown (toplist reachable)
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

func (r *Repository) queryScopeSummary(ctx context.Context, whereClause string) (ScopeSummary, error) {
	var s ScopeSummary
	q := fmt.Sprintf(`
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE d.current_status != 'pending'),
			COUNT(*) FILTER (WHERE d.current_status = 'pending'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok'),
			COUNT(*) FILTER (WHERE d.current_status NOT IN ('pending', 'ok')),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class IN ('hybrid_pq', 'pure_pq')),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'hybrid_pq'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'pure_pq'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'classical'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class = 'legacy'),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
			COUNT(*) FILTER (WHERE d.current_status = 'ok' AND d.used_www_fallback = TRUE),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok'),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class IN ('hybrid_pq', 'pure_pq')),
			COUNT(DISTINCT d.current_leaf_cert_hash) FILTER (WHERE d.current_status = 'ok' AND p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')),
			COUNT(DISTINCT d.apex_domain) FILTER (WHERE d.current_status = 'ok'),
			COUNT(DISTINCT d.apex_domain) FILTER (WHERE d.current_status = 'ok' AND p.kex_pq_class IN ('hybrid_pq', 'pure_pq'))
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		WHERE %s
	`, whereClause)

	err := r.db.QueryRowContext(ctx, q).Scan(
		&s.TotalDomains, &s.ScannedDomains, &s.PendingDomains,
		&s.ReachableDomains, &s.UnreachableDomains,
		&s.PQKexDomains, &s.HybridPQKexDomains, &s.PurePQKexDomains,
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

// BrowseDomains returns paginated public domains (toplist + opt-in public submissions).
func (r *Repository) BrowseDomains(ctx context.Context, f DomainListFilter) (*DomainListResult, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 100 {
		f.PageSize = 50
	}

	where := []string{"d.is_public = TRUE"}
	args := []any{}
	argIdx := 1

	if q := strings.TrimSpace(strings.ToLower(f.Query)); q != "" {
		where = append(where, fmt.Sprintf("(d.host LIKE $%d OR d.effective_host LIKE $%d)", argIdx, argIdx))
		args = append(args, "%"+q+"%")
		argIdx++
	}
	switch f.KexClass {
	case "pq":
		where = append(where, "p.kex_pq_class IN ('hybrid_pq', 'pure_pq')")
	case "hybrid_pq", "pure_pq", "classical", "legacy":
		where = append(where, fmt.Sprintf("p.kex_pq_class = $%d", argIdx))
		args = append(args, f.KexClass)
		argIdx++
	}
	if f.SigPQ == "pq" {
		where = append(where, "p.chain_sig_pq_class IN ('pure_pq', 'partial_pq')")
	} else if f.SigPQ == "classical" {
		where = append(where, "p.chain_sig_pq_class = 'classical'")
	}
	if f.TLSVersion != "" {
		where = append(where, fmt.Sprintf("p.tls_version = $%d", argIdx))
		args = append(args, f.TLSVersion)
		argIdx++
	}
	switch f.Status {
	case "ok", "pending":
		where = append(where, fmt.Sprintf("d.current_status = $%d", argIdx))
		args = append(args, f.Status)
		argIdx++
	case "error":
		where = append(where, "d.current_status NOT IN ('ok', 'pending')")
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
			COALESCE(p.leaf_sig_alg, ''), COALESCE(p.leaf_key_alg, ''), COALESCE(p.chain_sig_pq_class, ''),
			COALESCE(c.issuer_org, ''), d.last_scanned_at
		FROM domains d
		LEFT JOIN tls_profiles p ON p.id = d.current_profile_id
		LEFT JOIN certificates c ON c.cert_hash = d.current_leaf_cert_hash
		WHERE %s
		ORDER BY
			CASE WHEN d.current_status = 'pending' THEN 1 ELSE 0 END ASC,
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
		if err := rows.Scan(
			&it.Host, &it.EffectiveHost, &it.UsedWWFallback, &it.IsToplist, &it.ToplistRank,
			&it.CurrentStatus,
			&it.TLSVersion, &it.KeyExchange, &it.KexPQClass,
			&it.LeafSigAlg, &it.LeafKeyAlg, &it.ChainSigPQClass,
			&it.IssuerOrg, &it.LastScannedAt,
		); err != nil {
			return nil, err
		}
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

// GetDomainDetail fetches a domain's latest TLS state, certificate chain, and history.
func (r *Repository) GetDomainDetail(ctx context.Context, host string) (*DomainDetail, error) {
	d := &DomainDetail{}
	var chainHash, leafHash []byte
	err := r.db.QueryRowContext(ctx, `
		SELECT
			d.id, d.host, d.apex_domain, d.effective_host, d.used_www_fallback,
			d.is_toplist, d.toplist_rank, d.is_public, d.public_consent, d.source,
			d.current_status, d.current_error,
			COALESCE(p.tls_version, ''), COALESCE(p.cipher_suite, ''),
			COALESCE(p.key_exchange, ''), COALESCE(p.kex_pq_class, ''),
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
		&d.LeafSigAlg, &d.LeafKeyAlg, &d.LeafKeyBits,
		&d.ChainSigPQClass, &d.HelloRetryRequest, &d.ALPN,
		&chainHash, &leafHash,
		&d.LastScannedAt, &d.NextScanAt, &d.ConsecutiveFailures, &d.TotalScans,
	)
	if err != nil {
		return nil, err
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
		if err := rows.Scan(
			&hi.EffectiveHost, &hi.Status,
			&hi.TLSVersion, &hi.CipherSuite,
			&hi.KeyExchange, &hi.KexPQClass,
			&hi.LeafSigAlg, &hi.LeafKeyAlg, &hi.ChainSigPQClass,
			&hi.FirstSeenAt, &hi.LastSeenAt, &hi.SeenCount,
		); err != nil {
			return nil, err
		}
		d.History = append(d.History, hi)
	}

	return d, nil
}
