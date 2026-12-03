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
	ScanInterval       time.Duration
	IdleInterval       time.Duration
	RescanInterval     time.Duration
	ScanTimeout        time.Duration
	ProbeSpacing       time.Duration
	OnDemandProbeDelay time.Duration
	MaxToplistRank     int
}

// DefaultConfig returns conservative single-worker rate-limited defaults.
func DefaultConfig() Config {
	return Config{
		ScanInterval:       1 * time.Second,
		IdleInterval:       5 * time.Second,
		RescanInterval:     7 * 24 * time.Hour,
		ScanTimeout:        10 * time.Second,
		ProbeSpacing:       10 * time.Minute,
		OnDemandProbeDelay: 500 * time.Millisecond,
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
		"max_toplist_rank", w.cfg.MaxToplistRank,
	)

	if err := w.repo.RecoverStaleJobs(ctx); err != nil {
		w.logger.Warn("failed to recover stale scan_queue jobs", "error", err)
	}

	lastStatsRefresh := time.Time{}
	scansSinceRefresh := 0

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
			scansSinceRefresh++
			if time.Since(lastStatsRefresh) > 10*time.Minute || scansSinceRefresh >= 25 {
				if err := w.repo.RefreshDailyStats(ctx); err != nil {
					w.logger.Warn("failed to refresh daily stats", "error", err)
				}
				lastStatsRefresh = time.Now()
				scansSinceRefresh = 0
			}
			if !sleepCtx(ctx, 250*time.Millisecond) {
				return nil
			}
			continue
		}

		// 2. Run one due staggered PQ key exchange probe (spaced over time per domain).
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
			scansSinceRefresh++
			if time.Since(lastStatsRefresh) > 10*time.Minute || scansSinceRefresh >= 50 {
				if err := w.repo.RefreshDailyStats(ctx); err != nil {
					w.logger.Warn("failed to refresh daily stats", "error", err)
				}
				lastStatsRefresh = time.Now()
				scansSinceRefresh = 0
			}
			if !sleepCtx(ctx, w.cfg.ScanInterval) {
				return nil
			}
			continue
		}

		// 3. Otherwise pick one due domain from the weekly toplist survey for a baseline scan.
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
			scansSinceRefresh++
			if time.Since(lastStatsRefresh) > 10*time.Minute || scansSinceRefresh >= 50 {
				if err := w.repo.RefreshDailyStats(ctx); err != nil {
					w.logger.Warn("failed to refresh daily stats", "error", err)
				}
				lastStatsRefresh = time.Now()
				scansSinceRefresh = 0
			}
			if !sleepCtx(ctx, w.cfg.ScanInterval) {
				return nil
			}
			continue
		}

		// 4. Nothing due — refresh daily stats if stale and sleep.
		if time.Since(lastStatsRefresh) > 15*time.Minute {
			if err := w.repo.RefreshDailyStats(ctx); err != nil {
				w.logger.Warn("failed to refresh daily stats", "error", err)
			}
			lastStatsRefresh = time.Now()
		}
		if !sleepCtx(ctx, w.cfg.IdleInterval) {
			return nil
		}
	}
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
	alg, ok := scanner.LookupPQAlgorithm(due.Algorithm)
	if !ok {
		w.logger.Warn("skipping unknown PQ algorithm probe", "host", due.Host, "algorithm", due.Algorithm)
		return
	}
	res := w.scanner.ProbeKex(ctx, due.EffectiveHost, alg)
	if err := w.repo.RecordKexProbeResult(ctx, due.DomainID, res); err != nil {
		w.logger.Error("failed to persist kex probe", "host", due.Host, "algorithm", due.Algorithm, "error", err)
		return
	}
	w.logger.Info("probed PQ key exchange",
		"host", due.Host,
		"effective_host", due.EffectiveHost,
		"algorithm", res.Algorithm,
		"status", res.Status,
		"supported", res.Supported,
		"hrr", res.HelloRetryRequest,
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
