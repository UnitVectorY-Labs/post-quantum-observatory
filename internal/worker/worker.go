package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

// Config controls the single-worker background loop.
type Config struct {
	ScanInterval         time.Duration
	IdleInterval         time.Duration
	RescanInterval       time.Duration
	ScanTimeout          time.Duration
	ProbeSpacing         time.Duration
	OnDemandProbeDelay   time.Duration
	StatsRefreshInterval time.Duration
	MaxToplistRank       int
}

// DefaultConfig returns conservative single-worker rate-limited defaults.
func DefaultConfig() Config {
	return Config{
		ScanInterval:         1 * time.Second,
		IdleInterval:         5 * time.Second,
		RescanInterval:       7 * 24 * time.Hour,
		ScanTimeout:          10 * time.Second,
		ProbeSpacing:         10 * time.Minute,
		OnDemandProbeDelay:   500 * time.Millisecond,
		StatsRefreshInterval: 15 * time.Minute,
	}
}

// Worker processes on-demand scan_queue jobs, staggered per-algorithm PQ probes,
// and weekly background toplist rescans strictly one connection at a time.
type Worker struct {
	repo    *db.Repository
	scanner *scanner.Scanner
	cfg     Config
	logger  *slog.Logger
}

// New creates a single-threaded Worker.
func New(repo *db.Repository, sc *scanner.Scanner, cfg Config, logger *slog.Logger) *Worker {
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = 1 * time.Second
	}
	if cfg.IdleInterval <= 0 {
		cfg.IdleInterval = 5 * time.Second
	}
	if cfg.RescanInterval <= 0 {
		cfg.RescanInterval = 7 * 24 * time.Hour
	}
	if cfg.ProbeSpacing <= 0 {
		cfg.ProbeSpacing = 10 * time.Minute
	}
	if cfg.OnDemandProbeDelay < 0 {
		cfg.OnDemandProbeDelay = 500 * time.Millisecond
	}
	if cfg.StatsRefreshInterval <= 0 {
		cfg.StatsRefreshInterval = 15 * time.Minute
	}
	return &Worker{
		repo:    repo,
		scanner: sc,
		cfg:     cfg,
		logger:  logger,
	}
}

// Run executes the worker loop until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	w.logger.Info("starting single-threaded background worker",
		"scan_interval", w.cfg.ScanInterval.String(),
		"rescan_interval", w.cfg.RescanInterval.String(),
		"scan_timeout", w.cfg.ScanTimeout.String(),
		"probe_spacing", w.cfg.ProbeSpacing.String(),
		"ondemand_probe_delay", w.cfg.OnDemandProbeDelay.String(),
		"stats_refresh_interval", w.cfg.StatsRefreshInterval.String(),
		"max_toplist_rank", w.cfg.MaxToplistRank,
	)

	if err := w.repo.RecoverStaleJobs(ctx); err != nil {
		w.logger.Warn("failed to recover stale scan_queue jobs", "error", err)
	}

	lastStatsRefresh := time.Time{}

	for {
		if ctx.Err() != nil {
			w.logger.Info("worker shutting down")
			return nil
		}

		// 1. Always prioritize on-demand user submissions from scan_queue.
		job, err := w.repo.ClaimNextScanJob(ctx)
		if err != nil {
			w.logger.Error("failed to claim scan_queue job", "error", err)
			if !sleepCtx(ctx, w.cfg.IdleInterval) {
				return nil
			}
			continue
		}
		if job != nil {
			w.processQueueJob(ctx, job)
			w.maybeRefreshStats(ctx, &lastStatsRefresh)
			if !sleepCtx(ctx, 250*time.Millisecond) {
				return nil
			}
			continue
		}

		// 2. Run one due staggered key exchange probe (PQ prioritized before classical).
		probe, err := w.repo.NextDueKexProbe(ctx, w.cfg.MaxToplistRank)
		if err != nil {
			w.logger.Error("failed to fetch next due kex probe", "error", err)
			if !sleepCtx(ctx, w.cfg.IdleInterval) {
				return nil
			}
			continue
		}
		if probe != nil {
			w.processKexProbe(ctx, probe)
			w.maybeRefreshStats(ctx, &lastStatsRefresh)
			if !sleepCtx(ctx, w.cfg.ScanInterval) {
				return nil
			}
			continue
		}

		// 3. Run one due staggered cipher suite / legacy protocol probe.
		cipherProbe, err := w.repo.NextDueCipherProbe(ctx, w.cfg.MaxToplistRank)
		if err != nil {
			w.logger.Error("failed to fetch next due cipher probe", "error", err)
			if !sleepCtx(ctx, w.cfg.IdleInterval) {
				return nil
			}
			continue
		}
		if cipherProbe != nil {
			w.processCipherProbe(ctx, cipherProbe)
			w.maybeRefreshStats(ctx, &lastStatsRefresh)
			if !sleepCtx(ctx, w.cfg.ScanInterval) {
				return nil
			}
			continue
		}

		// 4. Otherwise pick one due domain from the weekly toplist survey for a baseline scan.
		due, err := w.repo.NextDueToplistDomain(ctx, w.cfg.MaxToplistRank)
		if err != nil {
			w.logger.Error("failed to fetch next due toplist domain", "error", err)
			if !sleepCtx(ctx, w.cfg.IdleInterval) {
				return nil
			}
			continue
		}
		if due != nil {
			w.processToplistDomain(ctx, due)
			w.maybeRefreshStats(ctx, &lastStatsRefresh)
			if !sleepCtx(ctx, w.cfg.ScanInterval) {
				return nil
			}
			continue
		}

		// 4. Nothing due — refresh daily stats if stale and sleep.
		w.maybeRefreshStats(ctx, &lastStatsRefresh)
		if !sleepCtx(ctx, w.cfg.IdleInterval) {
			return nil
		}
	}
}

func (w *Worker) maybeRefreshStats(ctx context.Context, lastRefresh *time.Time) {
	if !lastRefresh.IsZero() && time.Since(*lastRefresh) < w.cfg.StatsRefreshInterval {
		return
	}
	if err := w.repo.RefreshDailyStats(ctx); err != nil {
		w.logger.Warn("failed to refresh daily stats", "error", err)
	}
	*lastRefresh = time.Now()
}

func (w *Worker) processQueueJob(ctx context.Context, job *db.ScanJob) {
	// Only attempt www. fallback if user submitted a bare apex domain
	tryWW := job.Host == domain.ApexDomain(job.Host)
	w.logger.Info("processing queued scan", "job_id", job.ID, "host", job.Host, "public_consent", job.PublicConsent)

	res := w.scanner.ScanWithProbes(ctx, job.Host, tryWW, w.cfg.OnDemandProbeDelay)
	domID, err := w.repo.RecordScanResult(ctx, job.Host, false, job.PublicConsent, res, w.cfg.RescanInterval, w.cfg.ProbeSpacing)
	if err != nil {
		w.logger.Error("failed to persist queued scan", "job_id", job.ID, "host", job.Host, "error", err)
		_ = w.repo.CompleteScanJob(ctx, job.ID, 0, "internal error saving scan result")
		return
	}

	if err := w.repo.CompleteScanJob(ctx, job.ID, domID, ""); err != nil {
		w.logger.Error("failed to mark scan job complete", "job_id", job.ID, "error", err)
	}
	w.logger.Info("completed queued scan",
		"job_id", job.ID,
		"host", job.Host,
		"effective_host", res.EffectiveHost,
		"status", res.Status,
		"kex", res.KeyExchange,
		"probes", len(res.KexProbes),
		"leaf_sig", res.LeafSigAlg,
		"duration_ms", res.DurationMs,
	)
}

func (w *Worker) processKexProbe(ctx context.Context, due *db.DueKexProbe) {
	alg, ok := scanner.LookupKexAlgorithm(due.Algorithm)
	if !ok {
		w.logger.Warn("skipping unknown key exchange algorithm probe", "host", due.Host, "algorithm", due.Algorithm)
		return
	}
	res := w.scanner.ProbeKex(ctx, due.EffectiveHost, alg)
	if err := w.repo.RecordKexProbeResult(ctx, due.DomainID, res); err != nil {
		w.logger.Error("failed to persist kex probe", "host", due.Host, "algorithm", due.Algorithm, "error", err)
		return
	}
	w.logger.Info("probed key exchange algorithm",
		"host", due.Host,
		"effective_host", due.EffectiveHost,
		"algorithm", res.Algorithm,
		"class", res.PQClass,
		"status", res.Status,
		"supported", res.Supported,
		"hrr", res.HelloRetryRequest,
		"duration_ms", res.DurationMs,
	)
}

func (w *Worker) processCipherProbe(ctx context.Context, due *db.DueCipherProbe) {
	cp, ok := scanner.LookupCipherProbe(due.CipherSuite)
	if !ok {
		w.logger.Warn("skipping unknown cipher suite probe", "host", due.Host, "cipher_suite", due.CipherSuite)
		return
	}
	res := w.scanner.ProbeCipherSuite(ctx, due.EffectiveHost, cp)
	if err := w.repo.RecordCipherProbeResult(ctx, due.DomainID, res); err != nil {
		w.logger.Error("failed to persist cipher probe", "host", due.Host, "cipher_suite", due.CipherSuite, "error", err)
		return
	}
	w.logger.Info("probed cipher suite",
		"host", due.Host,
		"effective_host", due.EffectiveHost,
		"cipher_suite", res.CipherSuite,
		"tls_version", res.TLSVersion,
		"status", res.Status,
		"supported", res.Supported,
		"duration_ms", res.DurationMs,
	)
}

func (w *Worker) processToplistDomain(ctx context.Context, due *db.DueDomain) {
	tryWW := due.Host == domain.ApexDomain(due.Host)
	res := w.scanner.Scan(ctx, due.Host, tryWW)
	if _, err := w.repo.RecordScanResult(ctx, due.Host, true, true, res, w.cfg.RescanInterval, w.cfg.ProbeSpacing); err != nil {
		w.logger.Error("failed to persist toplist scan", "host", due.Host, "error", err)
		return
	}
	w.logger.Info("scanned toplist domain baseline",
		"host", due.Host,
		"effective_host", res.EffectiveHost,
		"www_fallback", res.UsedWWFallback,
		"status", res.Status,
		"tls", res.TLSVersion,
		"kex", res.KeyExchange,
		"kex_class", res.KexPQClass,
		"leaf_sig", res.LeafSigAlg,
		"duration_ms", res.DurationMs,
	)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
