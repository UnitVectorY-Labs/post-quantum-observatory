package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

// Config configures the HTTP web portal.
type Config struct {
	ListenAddr      string
	Version         string
	ShowVersion     bool
	SubmitRateLimit int
	SubmitWindow    time.Duration
	DomainCooldown  time.Duration
	StatsCacheTTL   time.Duration
}

// Server hosts the HTMX web portal.
type Server struct {
	repo       *db.Repository
	cfg        Config
	logger     *slog.Logger
	assets     *assetManifest
	limiter    *RateLimiter
	statsCache *statsCache
	templates  map[string]*template.Template
	partials   *template.Template
	httpSrv    *http.Server
}

// NewServer constructs a Server with embedded templates and static assets.
func NewServer(repo *db.Repository, cfg Config, logger *slog.Logger) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.DomainCooldown <= 0 {
		cfg.DomainCooldown = 10 * time.Minute
	}
	assets := newAssetManifest()
	funcMap := template.FuncMap{
		"assetURL": assets.URL,
		"pct": func(v float64) string {
			return fmt.Sprintf("%.1f%%", v)
		},
		"barWidth": func(v float64) string {
			if v < 0 {
				v = 0
			}
			if v > 100 {
				v = 100
			}
			return fmt.Sprintf("%.1f%%", v)
		},
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtNullTime": func(nt sql.NullTime) string {
			if !nt.Valid || nt.Time.IsZero() {
				return "—"
			}
			return nt.Time.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtDate": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02")
		},
		"kexBadgeClass": func(c string) string {
			switch c {
			case scanner.PQClassPurePQ:
				return "uvy-status--ok"
			case scanner.PQClassHybridPQ:
				return "uvy-status--info"
			case scanner.PQClassClassical:
				return "uvy-status--warn"
			case scanner.PQClassLegacy:
				return "uvy-status--danger"
			default:
				return ""
			}
		},
		"kexLabel": func(c string) string {
			switch c {
			case scanner.PQClassPurePQ:
				return "Pure PQ"
			case scanner.PQClassHybridPQ:
				return "Hybrid PQ"
			case scanner.PQClassClassical:
				return "Classical"
			case scanner.PQClassLegacy:
				return "Legacy"
			default:
				return "Unknown"
			}
		},
		"sigBadgeClass": func(c string) string {
			switch c {
			case scanner.PQClassPurePQ:
				return "uvy-status--ok"
			case scanner.PQClassPartialPQ:
				return "uvy-status--info"
			case scanner.PQClassClassical:
				return "uvy-status--warn"
			default:
				return ""
			}
		},
		"sigLabel": func(c string) string {
			switch c {
			case scanner.PQClassPurePQ:
				return "PQ Signatures"
			case scanner.PQClassPartialPQ:
				return "Partial PQ"
			case scanner.PQClassClassical:
				return "Classical"
			default:
				return "Unknown"
			}
		},
		"statusLabel": func(s string) string {
			switch s {
			case scanner.StatusOK:
				return "Reachable"
			case "pending":
				return "Pending"
			case scanner.StatusDNSNXDomain:
				return "DNS NXDOMAIN"
			case scanner.StatusDNSError:
				return "DNS Error"
			case scanner.StatusConnectRefused:
				return "Connection Refused"
			case scanner.StatusConnectTimeout:
				return "Timeout"
			case scanner.StatusTLSError:
				return "TLS Error"
			case scanner.StatusBlocked:
				return "Blocked"
			default:
				return "Error"
			}
		},
		"statusBadgeClass": func(s string) string {
			switch s {
			case scanner.StatusOK:
				return "uvy-status--ok"
			case "pending":
				return "uvy-status--info"
			default:
				return "uvy-status--danger"
			}
		},
		"probeStatusLabel": func(s string) string {
			switch s {
			case scanner.ProbeStatusSupported:
				return "Supported"
			case scanner.ProbeStatusUnsupported:
				return "Not Supported"
			case scanner.ProbeStatusPending:
				return "Pending"
			case scanner.ProbeStatusError:
				return "Unavailable"
			default:
				return s
			}
		},
		"probeStatusBadgeClass": func(s string) string {
			switch s {
			case scanner.ProbeStatusSupported:
				return "uvy-status--ok"
			case scanner.ProbeStatusUnsupported:
				return "uvy-status--warn"
			case scanner.ProbeStatusPending:
				return "uvy-status--info"
			case scanner.ProbeStatusError:
				return "uvy-status--danger"
			default:
				return ""
			}
		},
		"algBadgeClass": func(alg string) string {
			if a, ok := scanner.LookupPQAlgorithm(alg); ok {
				if a.PQClass == scanner.PQClassPurePQ {
					return "uvy-status--ok"
				}
				return "uvy-status--info"
			}
			return "uvy-status--info"
		},
		"cipherCatLabel": func(c string) string {
			switch c {
			case scanner.CipherCategoryCNSA2:
				return "CNSA 2.0 · 256-bit"
			case scanner.CipherCategoryTLS13_256:
				return "TLS 1.3 · 256-bit"
			case scanner.CipherCategoryTLS13_128:
				return "TLS 1.3 · 128-bit"
			case scanner.CipherCategoryTLS12ECDHE:
				return "TLS 1.2 · Classical"
			case scanner.CipherCategoryTLS12RSA:
				return "Disallowed · Static RSA"
			default:
				return c
			}
		},
		"cipherCatBadgeClass": func(c string) string {
			switch c {
			case scanner.CipherCategoryCNSA2:
				return "uvy-status--ok"
			case scanner.CipherCategoryTLS13_256:
				return "uvy-status--info"
			case scanner.CipherCategoryTLS13_128, scanner.CipherCategoryTLS12ECDHE:
				return "uvy-status--warn"
			case scanner.CipherCategoryTLS12RSA:
				return "uvy-status--danger"
			default:
				return ""
			}
		},
		"cipherCatBarClass": func(c string) string {
			switch c {
			case scanner.CipherCategoryCNSA2:
				return "pqo-bar-fill--pq"
			case scanner.CipherCategoryTLS13_256:
				return "pqo-bar-fill--hybrid"
			case scanner.CipherCategoryTLS13_128, scanner.CipherCategoryTLS12ECDHE:
				return "pqo-bar-fill--warn"
			case scanner.CipherCategoryTLS12RSA:
				return "pqo-bar-fill--danger"
			default:
				return ""
			}
		},
		"nistBadgeClass": func(st string) string {
			switch st {
			case scanner.NISTStatusPQApproved:
				return "uvy-status--ok"
			case scanner.NISTStatusInterim2028:
				return "uvy-status--info"
			case scanner.NISTStatusDeprecated2027:
				return "uvy-status--warn"
			case scanner.NISTStatusDisallowed:
				return "uvy-status--danger"
			default:
				return ""
			}
		},
		"nistLabel": func(st string) string {
			switch st {
			case scanner.NISTStatusPQApproved:
				return "PQ Approved"
			case scanner.NISTStatusInterim2028:
				return "Interim · Through 2028"
			case scanner.NISTStatusDeprecated2027:
				return "Deprecated · Post-2027"
			case scanner.NISTStatusDisallowed:
				return "Disallowed"
			default:
				return "Unknown"
			}
		},
		"nistBarClass": func(st string) string {
			switch st {
			case scanner.NISTStatusPQApproved:
				return "pqo-bar-fill--pq"
			case scanner.NISTStatusInterim2028:
				return "pqo-bar-fill--hybrid"
			case scanner.NISTStatusDeprecated2027:
				return "pqo-bar-fill--warn"
			case scanner.NISTStatusDisallowed:
				return "pqo-bar-fill--danger"
			default:
				return ""
			}
		},
		"kexNISTStatus": func(alg, pqClass string) string {
			return scanner.ClassifyKexNISTStatus(alg, pqClass)
		},
		"certKeyNISTStatus": func(keyAlg string, keyBits int, isPQKey bool) string {
			return scanner.ClassifyCertKeyNISTStatus(keyAlg, keyBits, isPQKey)
		},
		"certSigNISTStatus": func(sigAlg string, isPQSig bool) string {
			return scanner.ClassifyCertSigNISTStatus(sigAlg, isPQSig)
		},
		"certNISTStatus": func(keyAlg string, keyBits int, isPQKey bool, sigAlg string, isPQSig bool) string {
			return scanner.ClassifyCertNISTStatus(keyAlg, keyBits, isPQKey, sigAlg, isPQSig)
		},
		"joinAlgs": func(algs []string) string {
			if len(algs) == 0 {
				return "None"
			}
			return strings.Join(algs, ", ")
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"shortHash": func(h string) string {
			if len(h) > 16 {
				return h[:16]
			}
			return h
		},
	}

	pages := []string{"home.html", "domains.html", "domain.html", "inspect.html", "about.html"}
	pageTemplates := make(map[string]*template.Template, len(pages))
	for _, p := range pages {
		files := []string{"templates/base.html", "templates/" + p}
		if p == "domains.html" {
			files = append(files, "templates/domains_table.html")
		}
		if p == "inspect.html" {
			files = append(files, "templates/scan_status.html")
		}
		t, err := template.New("base.html").Funcs(funcMap).ParseFS(templatesFS, files...)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", p, err)
		}
		pageTemplates[p] = t
	}

	partials, err := template.New("partials").Funcs(funcMap).ParseFS(
		templatesFS,
		"templates/domains_table.html",
		"templates/scan_status.html",
	)
	if err != nil {
		return nil, fmt.Errorf("parse partials: %w", err)
	}

	s := &Server{
		repo:       repo,
		cfg:        cfg,
		logger:     logger,
		assets:     assets,
		limiter:    NewRateLimiter(cfg.SubmitRateLimit, cfg.SubmitWindow),
		statsCache: newStatsCache(cfg.StatsCacheTTL, repo.GetDashboardStats),
		templates:  pageTemplates,
		partials:   partials,
	}

	s.httpSrv = &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      s.Handler(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	return s, nil
}

// Handler builds the HTTP router with security headers and CSRF origin checks.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	staticSub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /", s.handleHome)
	mux.HandleFunc("GET /domains", s.handleDomains)
	mux.HandleFunc("GET /domain/{host}", s.handleDomainDetail)
	mux.HandleFunc("GET /inspect", s.handleInspectPage)
	mux.Handle("POST /inspect", s.wrapOriginCheck(http.HandlerFunc(s.handleInspectSubmit)))
	mux.HandleFunc("GET /scan/{id}", s.handleScanStatus)
	mux.HandleFunc("GET /about", s.handleAbout)

	return s.withSecurityHeaders(mux)
}

// Start runs ListenAndServe.
func (s *Server) Start() error {
	s.logger.Info("starting web portal", "addr", s.cfg.ListenAddr, "version", s.cfg.Version)
	err := s.httpSrv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) baseData(activeNav, title string) map[string]any {
	return map[string]any{
		"Title":       title,
		"ActiveNav":   activeNav,
		"Version":     s.cfg.Version,
		"ShowVersion": s.cfg.ShowVersion,
	}
}

func (s *Server) renderPage(w http.ResponseWriter, page string, data map[string]any) {
	t, ok := s.templates[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		s.logger.Error("render page failed", "page", page, "error", err)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	stats, err := s.statsCache.Get(r.Context())
	if err != nil {
		s.logger.Error("load dashboard stats failed", "error", err)
		http.Error(w, "failed to load statistics", http.StatusInternalServerError)
		return
	}
	data := s.baseData("home", "Post Quantum Observatory — UnitVectorY-Labs")
	data["Stats"] = stats
	s.renderPage(w, "home.html", data)
}

func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	view := strings.TrimSpace(q.Get("view"))
	if view != "sig" {
		view = "kex"
	}
	filter := db.DomainListFilter{
		View:        view,
		Query:       strings.TrimSpace(q.Get("q")),
		KexClass:    strings.TrimSpace(q.Get("kex")),
		PQAlgorithm: strings.TrimSpace(q.Get("alg")),
		Source:      strings.TrimSpace(q.Get("source")),
		Page:        page,
		PageSize:    50,
	}
	result, err := s.repo.BrowseDomains(r.Context(), filter)
	if err != nil {
		s.logger.Error("browse domains failed", "error", err)
		http.Error(w, "failed to query domains", http.StatusInternalServerError)
		return
	}

	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.partials.ExecuteTemplate(w, "domains_table", map[string]any{
			"Filter": filter,
			"Result": result,
		}); err != nil {
			s.logger.Error("render domains_table failed", "error", err)
		}
		return
	}

	data := s.baseData("domains", "Browse Domains — Post Quantum Observatory")
	data["Filter"] = filter
	data["Result"] = result
	data["PQAlgorithms"] = scanner.PQProbeAlgorithms
	s.renderPage(w, "domains.html", data)
}

func (s *Server) handleDomainDetail(w http.ResponseWriter, r *http.Request) {
	rawHost := r.PathValue("host")
	host, err := domain.NormalizeAndValidate(rawHost)
	if err != nil {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	detail, err := s.repo.GetDomainDetail(r.Context(), host)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.logger.Error("load domain detail failed", "host", host, "error", err)
		http.Error(w, "failed to load domain", http.StatusInternalServerError)
		return
	}

	data := s.baseData("domains", host+" — Post Quantum Observatory")
	data["Domain"] = detail
	s.renderPage(w, "domain.html", data)
}

func (s *Server) handleInspectPage(w http.ResponseWriter, r *http.Request) {
	data := s.baseData("inspect", "Inspect Domain — Post Quantum Observatory")
	data["InitialHost"] = strings.TrimSpace(r.URL.Query().Get("host"))
	data["RateLimit"] = s.cfg.SubmitRateLimit
	data["RateWindow"] = s.cfg.SubmitWindow.String()
	s.renderPage(w, "inspect.html", data)
}

func (s *Server) handleInspectSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderScanError(w, r, http.StatusBadRequest, "Invalid form submission.")
		return
	}
	rawHost := r.FormValue("domain")
	publicConsent := r.FormValue("public_consent") == "on" || r.FormValue("public_consent") == "true"

	host, err := domain.NormalizeAndValidate(rawHost)
	if err != nil {
		s.renderScanError(w, r, http.StatusBadRequest, fmt.Sprintf("Invalid domain or URL: %s", err.Error()))
		return
	}

	// Portal rate limit per client IP
	if allowed, retryAfter := s.limiter.Allow(clientIP(r)); !allowed {
		s.renderScanError(w, r, http.StatusTooManyRequests,
			fmt.Sprintf("Submission rate limit reached. Please try again in %s.", retryAfter.Round(time.Second)))
		return
	}

	// Per-domain cooldown check
	recent, wait, err := s.repo.RecentDomainScan(r.Context(), host, s.cfg.DomainCooldown)
	if err == nil && recent {
		detail, dErr := s.repo.GetDomainDetail(r.Context(), host)
		if dErr == nil {
			s.renderScanResult(w, r, map[string]any{
				"Status":  "cached",
				"Host":    host,
				"Domain":  detail,
				"Message": fmt.Sprintf("This domain was recently scanned. Showing the latest result (next refresh available in %s).", wait.Round(time.Second)),
			})
			return
		}
	}

	jobID, err := s.repo.EnqueueScan(r.Context(), host, publicConsent)
	if err != nil {
		s.logger.Error("enqueue scan failed", "host", host, "error", err)
		s.renderScanError(w, r, http.StatusInternalServerError, "Failed to queue scan job. Please try again.")
		return
	}

	s.renderScanResult(w, r, map[string]any{
		"Status": "pending",
		"JobID":  jobID,
		"Host":   host,
	})
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid scan id", http.StatusBadRequest)
		return
	}
	job, err := s.repo.GetScanJob(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.logger.Error("get scan job failed", "id", id, "error", err)
		http.Error(w, "failed to load scan status", http.StatusInternalServerError)
		return
	}

	payload := map[string]any{
		"Status":       job.Status,
		"JobID":        job.ID,
		"Host":         job.Host,
		"ErrorMessage": job.ErrorMessage,
	}
	if job.Status == "completed" {
		if detail, err := s.repo.GetDomainDetail(r.Context(), job.Host); err == nil {
			payload["Domain"] = detail
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.partials.ExecuteTemplate(w, "scan_status", payload); err != nil {
		s.logger.Error("render scan_status failed", "error", err)
	}
}

func (s *Server) renderScanError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	payload := map[string]any{
		"Status":       "error",
		"ErrorMessage": msg,
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_ = s.partials.ExecuteTemplate(w, "scan_status", payload)
		return
	}
	data := s.baseData("inspect", "Inspect Domain — Post Quantum Observatory")
	data["ScanPayload"] = payload
	data["RateLimit"] = s.cfg.SubmitRateLimit
	data["RateWindow"] = s.cfg.SubmitWindow.String()
	w.WriteHeader(code)
	s.renderPage(w, "inspect.html", data)
}

func (s *Server) renderScanResult(w http.ResponseWriter, r *http.Request, payload map[string]any) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = s.partials.ExecuteTemplate(w, "scan_status", payload)
		return
	}
	data := s.baseData("inspect", "Inspect Domain — Post Quantum Observatory")
	data["ScanPayload"] = payload
	data["RateLimit"] = s.cfg.SubmitRateLimit
	data["RateWindow"] = s.cfg.SubmitWindow.String()
	s.renderPage(w, "inspect.html", data)
}

func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	data := s.baseData("about", "Methodology — Post Quantum Observatory")
	s.renderPage(w, "about.html", data)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) wrapOriginCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "cross-site request blocked", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "origin mismatch", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
