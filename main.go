package main

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	_ "github.com/lib/pq"
)

// Version is set via ldflags at build time.
var Version = "dev"

//go:embed internal/web/static
var staticFS embed.FS

func init() {
	if Version == "dev" || Version == "" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			Version = info.Main.Version
		}
	}
}

var helloTmpl = template.Must(template.New("hello").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Post Quantum Observatory — UnitVectorY-Labs</title>
  <link rel="icon" type="image/svg+xml" href="/static/img/uvy-standalone-mark-light.svg" media="(prefers-color-scheme: light)">
  <link rel="icon" type="image/svg+xml" href="/static/img/uvy-standalone-mark-dark.svg" media="(prefers-color-scheme: dark)">
  <link rel="stylesheet" href="/static/css/uvy.css">
  <script src="/static/js/uvy.js"></script>
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="site-header">
    <div class="header-inner">
      <div class="header-identity">
        <a class="brand" href="/">
          <svg class="uvy-mark" width="28" height="28" viewBox="0 0 100 100" aria-hidden="true">
            <polygon points="50,6 91,29 50,52 9,29" fill="#F25C05"/>
            <polygon points="9,29 50,52 50,94 9,71" fill="light-dark(#111827,#e2e8f0)"/>
            <polygon points="91,29 50,52 50,94 91,71" fill="light-dark(#4b5565,#94a3b8)"/>
          </svg>
          <span>Post Quantum Observatory</span>
        </a>
      </div>
      <nav aria-label="Primary"></nav>
      <button id="theme" class="icon-button" type="button" aria-label="Toggle color theme" hidden></button>
    </div>
  </header>
  <main class="page" id="main">
    <div class="uvy-page-header">
      <h1>Post Quantum Observatory</h1>
      <p class="uvy-lead">Surveying TLS post-quantum key exchange and signature algorithm adoption across the Internet.</p>
    </div>
    <section class="uvy-panel">
      <div class="uvy-panel__header">
        <h2>Deployment Status</h2>
        <span class="uvy-status {{if .DBConnected}}uvy-status--ok{{else}}uvy-status--warn{{end}}">{{.DBStatus}}</span>
      </div>
      <dl class="uvy-kv">
        <dt>Mode</dt><dd>web</dd>
        <dt>Version</dt><dd>{{.Version}}</dd>
        <dt>Database</dt><dd>{{.DBStatus}}</dd>
      </dl>
    </section>
  </main>
  <footer class="site-footer">
    <div class="footer-inner">
      <p>UnitVectorY-Labs <span class="footer-sep" aria-hidden="true">|</span> MIT License <span class="footer-sep" aria-hidden="true">|</span> <a href="https://github.com/UnitVectorY-Labs/post-quantum-observatory"><strong>post-quantum-observatory</strong></a> on GitHub</p>
      <p class="version">Version {{.Version}}</p>
    </div>
  </footer>
</body>
</html>`))

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	mode := strings.ToLower(strings.TrimSpace(os.Getenv("PQO_MODE")))
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve-web", "web":
			mode = "web"
		case "worker":
			mode = "worker"
		}
	}
	if mode == "" {
		mode = "web"
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch mode {
	case "worker":
		runWorker(ctx, logger)
	case "web":
		if err := runWeb(ctx, logger); err != nil {
			logger.Error("web server failed", "error", err)
			os.Exit(1)
		}
	default:
		logger.Error("unknown PQO_MODE", "mode", mode)
		os.Exit(1)
	}
}

func checkDB(ctx context.Context) (bool, string) {
	host := os.Getenv("DB_HOST")
	if host == "" {
		return false, "not configured"
	}
	port := os.Getenv("DB_PORT")
	if port == "" {
		port = "5432"
	}
	user := os.Getenv("DB_USER")
	pass := os.Getenv("DB_PASSWORD")
	name := os.Getenv("DB_NAME")
	sslmode := os.Getenv("DB_SSLMODE")
	if sslmode == "" {
		sslmode = "disable"
	}
	dsn := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s connect_timeout=3",
		host, port, user, pass, name, sslmode)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return false, "error"
	}
	defer db.Close()
	pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return false, "unreachable"
	}
	return true, "connected"
}

func newMux() http.Handler {
	mux := http.NewServeMux()
	staticSub, _ := fs.Sub(staticFS, "internal/web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		ok, status := checkDB(r.Context())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = helloTmpl.Execute(w, map[string]any{
			"Version":     Version,
			"DBConnected": ok,
			"DBStatus":    status,
		})
	})
	return mux
}

func runWeb(ctx context.Context, logger *slog.Logger) error {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:         addr,
		Handler:      newMux(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting web server", "addr", addr, "version", Version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down web server")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

func runWorker(ctx context.Context, logger *slog.Logger) {
	logger.Info("starting background worker (phase 1 placeholder)", "version", Version)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		ok, status := checkDB(ctx)
		logger.Info("worker heartbeat", "db_connected", ok, "db_status", status)
		select {
		case <-ctx.Done():
			logger.Info("shutting down worker")
			return
		case <-ticker.C:
		}
	}
}
