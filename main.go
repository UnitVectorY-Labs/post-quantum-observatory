package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/toplist"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/web"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/worker"
)

// Version is set via ldflags at build time.
var Version = "dev"

func init() {
	if Version == "dev" || Version == "" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			Version = info.Main.Version
		}
	}
}

type dbFlags struct {
	Host     string
	Port     string
	User     string
	Password string
	Name     string
	SSLMode  string
}

func addDBFlags(cmd *cobra.Command, f *dbFlags) {
	cmd.Flags().StringVar(&f.Host, "db-host", "", "PostgreSQL host (env: DB_HOST)")
	cmd.Flags().StringVar(&f.Port, "db-port", "", "PostgreSQL port (env: DB_PORT)")
	cmd.Flags().StringVar(&f.User, "db-user", "", "PostgreSQL user (env: DB_USER)")
	cmd.Flags().StringVar(&f.Password, "db-password", "", "PostgreSQL password (env: DB_PASSWORD)")
	cmd.Flags().StringVar(&f.Name, "db-name", "", "PostgreSQL database name (env: DB_NAME)")
	cmd.Flags().StringVar(&f.SSLMode, "db-sslmode", "", "PostgreSQL SSL mode (env: DB_SSLMODE)")
}

func (f *dbFlags) toConfig() *db.Config {
	return &db.Config{
		Host:     firstNonEmpty(f.Host, os.Getenv("DB_HOST"), "localhost"),
		Port:     firstNonEmpty(f.Port, os.Getenv("DB_PORT"), "5432"),
		User:     firstNonEmpty(f.User, os.Getenv("DB_USER")),
		Password: firstNonEmpty(f.Password, os.Getenv("DB_PASSWORD")),
		DBName:   firstNonEmpty(f.Name, os.Getenv("DB_NAME")),
		SSLMode:  firstNonEmpty(f.SSLMode, os.Getenv("DB_SSLMODE"), "disable"),
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func newLogger(verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose || envBool("PQO_VERBOSE", false) {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func main() {
	rootCmd := newRootCmd()
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var verbose bool
	var dbf dbFlags

	root := &cobra.Command{
		Use:     "post-quantum-observatory",
		Short:   "Surveys TLS post-quantum key exchange and signature algorithm adoption",
		Version: Version,
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := strings.ToLower(firstNonEmpty(os.Getenv("PQO_MODE"), "web"))
			switch mode {
			case "web", "serve-web":
				return runWeb(cmd.Context(), dbf.toConfig(), web.Config{
					ListenAddr:      firstNonEmpty(os.Getenv("LISTEN_ADDR"), ":8080"),
					Version:         Version,
					ShowVersion:     envBool("SHOW_VERSION", true),
					SubmitRateLimit: envInt("PQO_SUBMIT_RATE_LIMIT", 10),
					SubmitWindow:    envDuration("PQO_SUBMIT_RATE_WINDOW", time.Hour),
					DomainCooldown:  envDuration("PQO_DOMAIN_COOLDOWN", 10*time.Minute),
					StatsCacheTTL:   envDuration("PQO_STATS_CACHE_TTL", 2*time.Minute),
				}, newLogger(verbose))
			case "worker":
				wcfg := worker.Config{
					ScanInterval:         envDuration("PQO_SCAN_INTERVAL", 1*time.Second),
					IdleInterval:         envDuration("PQO_IDLE_INTERVAL", 5*time.Second),
					RescanInterval:       time.Duration(envInt("PQO_RESCAN_DAYS", 7)) * 24 * time.Hour,
					ScanTimeout:          envDuration("PQO_SCAN_TIMEOUT", 10*time.Second),
					ProbeSpacing:         envDuration("PQO_PROBE_SPACING", 10*time.Minute),
					OnDemandProbeDelay:   envDuration("PQO_ONDEMAND_PROBE_DELAY", 500*time.Millisecond),
					StatsRefreshInterval: envDuration("PQO_STATS_REFRESH_INTERVAL", 15*time.Minute),
					MaxToplistRank:       envInt("PQO_MAX_TOPLIST_RANK", 0),
				}
				return runWorker(cmd.Context(), dbf.toConfig(), wcfg, newLogger(verbose))
			case "migrate":
				return runMigrateUp(dbf.toConfig(), newLogger(verbose))
			default:
				return fmt.Errorf("unknown PQO_MODE %q (expected web, worker, or migrate)", mode)
			}
		},
	}
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable debug logging (env: PQO_VERBOSE)")
	addDBFlags(root, &dbf)

	// serve-web
	var webListen string
	var webShowVersion bool
	var webRateLimit int
	var webRateWindow, webCooldown, webStatsCacheTTL time.Duration
	var webDB dbFlags
	serveWebCmd := &cobra.Command{
		Use:   "serve-web",
		Short: "Run the HTMX web portal",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := web.Config{
				ListenAddr:      firstNonEmpty(webListen, os.Getenv("LISTEN_ADDR"), ":8080"),
				Version:         Version,
				ShowVersion:     webShowVersion,
				SubmitRateLimit: webRateLimit,
				SubmitWindow:    webRateWindow,
				DomainCooldown:  webCooldown,
				StatsCacheTTL:   webStatsCacheTTL,
			}
			if !cmd.Flags().Changed("show-version") {
				cfg.ShowVersion = envBool("SHOW_VERSION", true)
			}
			if !cmd.Flags().Changed("submit-rate-limit") {
				cfg.SubmitRateLimit = envInt("PQO_SUBMIT_RATE_LIMIT", 10)
			}
			if !cmd.Flags().Changed("submit-rate-window") {
				cfg.SubmitWindow = envDuration("PQO_SUBMIT_RATE_WINDOW", time.Hour)
			}
			if !cmd.Flags().Changed("domain-cooldown") {
				cfg.DomainCooldown = envDuration("PQO_DOMAIN_COOLDOWN", 10*time.Minute)
			}
			if !cmd.Flags().Changed("stats-cache-ttl") {
				cfg.StatsCacheTTL = envDuration("PQO_STATS_CACHE_TTL", 2*time.Minute)
			}
			return runWeb(cmd.Context(), webDB.toConfig(), cfg, newLogger(verbose))
		},
	}
	addDBFlags(serveWebCmd, &webDB)
	serveWebCmd.Flags().StringVar(&webListen, "listen", "", "HTTP listen address (env: LISTEN_ADDR, default :8080)")
	serveWebCmd.Flags().BoolVar(&webShowVersion, "show-version", true, "Show version in footer (env: SHOW_VERSION)")
	serveWebCmd.Flags().IntVar(&webRateLimit, "submit-rate-limit", 10, "Max submissions per IP per window (env: PQO_SUBMIT_RATE_LIMIT)")
	serveWebCmd.Flags().DurationVar(&webRateWindow, "submit-rate-window", time.Hour, "Submission rate limit window (env: PQO_SUBMIT_RATE_WINDOW)")
	serveWebCmd.Flags().DurationVar(&webCooldown, "domain-cooldown", 10*time.Minute, "Per-domain rescan cooldown (env: PQO_DOMAIN_COOLDOWN)")
	serveWebCmd.Flags().DurationVar(&webStatsCacheTTL, "stats-cache-ttl", 2*time.Minute, "In-memory cache TTL for home dashboard statistics, 0 disables (env: PQO_STATS_CACHE_TTL)")

	// worker
	var wScanInterval, wIdleInterval, wTimeout, wProbeSpacing, wOnDemandDelay, wStatsRefreshInterval time.Duration
	var wRescanDays, wMaxRank int
	var workerDB dbFlags
	workerCmd := &cobra.Command{
		Use:   "worker",
		Short: "Run the single-threaded background TLS scanner worker",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := worker.Config{
				ScanInterval:         wScanInterval,
				IdleInterval:         wIdleInterval,
				RescanInterval:       time.Duration(wRescanDays) * 24 * time.Hour,
				ScanTimeout:          wTimeout,
				ProbeSpacing:         wProbeSpacing,
				OnDemandProbeDelay:   wOnDemandDelay,
				StatsRefreshInterval: wStatsRefreshInterval,
				MaxToplistRank:       wMaxRank,
			}
			if !cmd.Flags().Changed("scan-interval") {
				cfg.ScanInterval = envDuration("PQO_SCAN_INTERVAL", 1*time.Second)
			}
			if !cmd.Flags().Changed("idle-interval") {
				cfg.IdleInterval = envDuration("PQO_IDLE_INTERVAL", 5*time.Second)
			}
			if !cmd.Flags().Changed("rescan-days") {
				cfg.RescanInterval = time.Duration(envInt("PQO_RESCAN_DAYS", 7)) * 24 * time.Hour
			}
			if !cmd.Flags().Changed("scan-timeout") {
				cfg.ScanTimeout = envDuration("PQO_SCAN_TIMEOUT", 10*time.Second)
			}
			if !cmd.Flags().Changed("probe-spacing") {
				cfg.ProbeSpacing = envDuration("PQO_PROBE_SPACING", 10*time.Minute)
			}
			if !cmd.Flags().Changed("ondemand-probe-delay") {
				cfg.OnDemandProbeDelay = envDuration("PQO_ONDEMAND_PROBE_DELAY", 500*time.Millisecond)
			}
			if !cmd.Flags().Changed("stats-refresh-interval") {
				cfg.StatsRefreshInterval = envDuration("PQO_STATS_REFRESH_INTERVAL", 15*time.Minute)
			}
			if !cmd.Flags().Changed("max-toplist-rank") {
				cfg.MaxToplistRank = envInt("PQO_MAX_TOPLIST_RANK", 0)
			}
			return runWorker(cmd.Context(), workerDB.toConfig(), cfg, newLogger(verbose))
		},
	}
	addDBFlags(workerCmd, &workerDB)
	workerCmd.Flags().DurationVar(&wScanInterval, "scan-interval", 1*time.Second, "Delay between background scans/probes (env: PQO_SCAN_INTERVAL)")
	workerCmd.Flags().DurationVar(&wIdleInterval, "idle-interval", 5*time.Second, "Sleep when no domains or probes are due (env: PQO_IDLE_INTERVAL)")
	workerCmd.Flags().IntVar(&wRescanDays, "rescan-days", 7, "Days between scheduled rescans (env: PQO_RESCAN_DAYS)")
	workerCmd.Flags().DurationVar(&wTimeout, "scan-timeout", 10*time.Second, "Per-connection TLS scan timeout (env: PQO_SCAN_TIMEOUT)")
	workerCmd.Flags().DurationVar(&wProbeSpacing, "probe-spacing", 10*time.Minute, "Minimum spacing between staggered PQ algorithm probes to the same domain (env: PQO_PROBE_SPACING)")
	workerCmd.Flags().DurationVar(&wOnDemandDelay, "ondemand-probe-delay", 500*time.Millisecond, "Delay between sequential PQ probes for on-demand /inspect scans (env: PQO_ONDEMAND_PROBE_DELAY)")
	workerCmd.Flags().DurationVar(&wStatsRefreshInterval, "stats-refresh-interval", 15*time.Minute, "Minimum interval between daily_stats snapshot refreshes (env: PQO_STATS_REFRESH_INTERVAL)")
	workerCmd.Flags().IntVar(&wMaxRank, "max-toplist-rank", 0, "Maximum toplist rank to crawl, 0 = unlimited (env: PQO_MAX_TOPLIST_RANK)")

	// migrate
	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Manage PostgreSQL schema migrations",
	}
	var migUpDB dbFlags
	migrateUpCmd := &cobra.Command{
		Use:   "up",
		Short: "Apply all pending database migrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMigrateUp(migUpDB.toConfig(), newLogger(verbose))
		},
	}
	addDBFlags(migrateUpCmd, &migUpDB)

	var migStatusDB dbFlags
	migrateStatusCmd := &cobra.Command{
		Use:   "status",
		Short: "Print current database migration version",
		RunE: func(cmd *cobra.Command, args []string) error {
			database, err := db.Open(migStatusDB.toConfig())
			if err != nil {
				return err
			}
			defer database.Close()
			v, dirty, err := db.MigrationStatus(database.DB)
			if err != nil {
				return err
			}
			fmt.Printf("version=%d expected=%d dirty=%v\n", v, db.ExpectedVersion, dirty)
			return nil
		},
	}
	addDBFlags(migrateStatusCmd, &migStatusDB)
	migrateCmd.AddCommand(migrateUpCmd, migrateStatusCmd)

	// ingest-toplist
	var tlSource, tlFile, tlURL, tlCFToken string
	var tlLimit int
	var tlDB dbFlags
	ingestCmd := &cobra.Command{
		Use:   "ingest-toplist",
		Short: "Import top domains into the survey database",
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := newLogger(verbose)
			database, err := db.Open(tlDB.toConfig())
			if err != nil {
				return err
			}
			defer database.Close()
			if err := db.CheckMigrationVersion(database.DB); err != nil {
				return err
			}

			src := strings.ToLower(firstNonEmpty(tlSource, os.Getenv("PQO_TOPLIST_SOURCE"), "tranco"))
			var entries []db.ToplistEntry
			switch src {
			case "tranco":
				logger.Info("fetching top domains from Tranco", "limit", tlLimit)
				entries, err = toplist.FetchTranco(cmd.Context(), nil, tlURL, tlLimit)
			case "cloudflare":
				tok := firstNonEmpty(tlCFToken, os.Getenv("CLOUDFLARE_API_TOKEN"))
				logger.Info("fetching top domains from Cloudflare Radar", "limit", tlLimit)
				entries, err = toplist.FetchCloudflare(cmd.Context(), nil, tlURL, tok, tlLimit)
			case "file":
				if tlFile == "" {
					return fmt.Errorf("--file is required when --source=file")
				}
				logger.Info("reading top domains from file", "path", tlFile, "limit", tlLimit)
				entries, err = toplist.ReadFile(tlFile, tlLimit)
			default:
				return fmt.Errorf("unknown toplist source %q (expected tranco, cloudflare, or file)", src)
			}
			if err != nil {
				return err
			}

			repo := db.NewRepository(database)
			total := 0
			batchSize := 500
			for i := 0; i < len(entries); i += batchSize {
				end := min(i+batchSize, len(entries))
				n, err := repo.BulkUpsertToplist(cmd.Context(), entries[i:end])
				if err != nil {
					return err
				}
				total += n
				logger.Info("upserted toplist batch", "upserted", total, "of", len(entries))
			}
			logger.Info("ingest-toplist complete", "source", src, "domains", total)
			return nil
		},
	}
	addDBFlags(ingestCmd, &tlDB)
	ingestCmd.Flags().StringVar(&tlSource, "source", "tranco", "Toplist source: tranco, cloudflare, or file (env: PQO_TOPLIST_SOURCE)")
	ingestCmd.Flags().StringVar(&tlFile, "file", "", "Path to local domain list when --source=file")
	ingestCmd.Flags().StringVar(&tlURL, "url", "", "Override download URL for toplist")
	ingestCmd.Flags().StringVar(&tlCFToken, "cloudflare-token", "", "Cloudflare Radar API token (env: CLOUDFLARE_API_TOKEN)")
	ingestCmd.Flags().IntVar(&tlLimit, "limit", 10000, "Maximum number of top domains to import")

	// scan (single-domain CLI test tool, no DB required)
	var scanTimeout, scanProbeDelay time.Duration
	var scanNoWW bool
	scanCmd := &cobra.Command{
		Use:   "scan <domain>",
		Short: "Perform a one-off TLS post-quantum scan from the CLI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, err := domain.NormalizeAndValidate(args[0])
			if err != nil {
				return err
			}
			sc := scanner.New(scanTimeout)
			res := sc.ScanWithProbes(cmd.Context(), host, !scanNoWW && host == domain.ApexDomain(host), scanProbeDelay)
			fmt.Printf("Host:            %s\n", res.RequestedHost)
			fmt.Printf("Effective Host:  %s (www fallback: %v)\n", res.EffectiveHost, res.UsedWWFallback)
			fmt.Printf("Status:          %s\n", res.Status)
			if res.ErrorMessage != "" {
				fmt.Printf("Error:           %s\n", res.ErrorMessage)
				return nil
			}
			fmt.Printf("TLS Version:     %s\n", res.TLSVersion)
			fmt.Printf("Cipher Suite:    %s\n", res.CipherSuite)
			fmt.Printf("Default KEX:     %s (%s)\n", res.KeyExchange, res.KexPQClass)
			fmt.Printf("Leaf Signature:  %s (chain class: %s)\n", res.LeafSigAlg, res.ChainSigPQClass)
			fmt.Printf("Leaf Public Key: %s\n", res.LeafKeyAlg)
			fmt.Printf("PQ Key Exchange Support:\n")
			for _, p := range res.KexProbes {
				extra := ""
				if p.HelloRetryRequest {
					extra = " [HRR]"
				}
				fmt.Printf("  %-20s %-10s %s%s\n", p.Algorithm, "("+p.PQClass+")", p.Status, extra)
			}
			fmt.Printf("Classical Key Exchange Support:\n")
			for _, p := range res.ClassicalKexProbes {
				extra := ""
				if p.HelloRetryRequest {
					extra = " [HRR]"
				}
				fmt.Printf("  %-20s %-10s %s%s\n", p.Algorithm, "("+p.PQClass+")", p.Status, extra)
			}
			fmt.Printf("Cipher Suite & Protocol Support:\n")
			for _, p := range res.CipherProbes {
				fmt.Printf("  %-30s %-9s %s\n", p.CipherSuite, "("+p.TLSVersion+")", p.Status)
			}
			fmt.Printf("Duration:        %dms\n", res.DurationMs)
			return nil
		},
	}
	scanCmd.Flags().DurationVar(&scanTimeout, "timeout", 10*time.Second, "TLS handshake timeout")
	scanCmd.Flags().DurationVar(&scanProbeDelay, "probe-delay", 500*time.Millisecond, "Delay between sequential PQ algorithm probes")
	scanCmd.Flags().BoolVar(&scanNoWW, "no-www-fallback", false, "Disable www. fallback for apex domains")

	root.AddCommand(serveWebCmd, workerCmd, migrateCmd, ingestCmd, scanCmd)
	return root
}

func runMigrateUp(dbCfg *db.Config, logger *slog.Logger) error {
	database, err := db.Open(dbCfg)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := db.MigrateUp(database.DB); err != nil {
		return err
	}
	v, dirty, err := db.MigrationStatus(database.DB)
	if err != nil {
		return err
	}
	logger.Info("migrations applied", "version", v, "dirty", dirty)
	return nil
}

func runWeb(parentCtx context.Context, dbCfg *db.Config, webCfg web.Config, logger *slog.Logger) error {
	database, err := db.Open(dbCfg)
	if err != nil {
		return fmt.Errorf("database connection: %w", err)
	}
	defer database.Close()

	if err := db.CheckMigrationVersion(database.DB); err != nil {
		return fmt.Errorf("migration check: %w", err)
	}

	repo := db.NewRepository(database)
	srv, err := web.NewServer(repo, webCfg, logger)
	if err != nil {
		return fmt.Errorf("create web server: %w", err)
	}

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down web portal")
		shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

func runWorker(parentCtx context.Context, dbCfg *db.Config, wCfg worker.Config, logger *slog.Logger) error {
	database, err := db.Open(dbCfg)
	if err != nil {
		return fmt.Errorf("database connection: %w", err)
	}
	defer database.Close()

	if err := db.CheckMigrationVersion(database.DB); err != nil {
		return fmt.Errorf("migration check: %w", err)
	}

	repo := db.NewRepository(database)
	sc := scanner.New(wCfg.ScanTimeout)
	w := worker.New(repo, sc, wCfg, logger)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return w.Run(ctx)
}
