# AGENTS.md

## Overview

`post-quantum-observatory` is a Go web portal and single-threaded background worker backed by PostgreSQL that surveys post-quantum TLS adoption (both handshake key exchange and certificate signatures) across popular domains on the Internet.

## Key Design Decisions

- **Single binary & container image**: One Go binary serves the web portal (`serve-web` / `PQO_MODE=web`), the background scanner (`worker` / `PQO_MODE=worker`), database migrations (`migrate up` / `migrate status`), top-list ingestion (`ingest-toplist`), and one-off CLI scans (`scan`).
- **Minimal HTMX frontend**: Uses Go `html/template`, embedded `uvy.css` and `uvy.js`, inline Tabler SVG symbols, and `htmx.min.js` with zero CSS/JS build pipeline. All assets, templates, and SQL migrations are embedded via `//go:embed`.
- **Single-worker rate-limited scanning**: The background worker scans strictly one domain at a time (`concurrency = 1`), always prioritizing on-demand submissions from `scan_queue` before processing due weekly survey domains.
- **Compact, change-tracked PostgreSQL storage**: Unique TLS handshake/signature combinations are deduplicated in `tls_profiles`, certificates are stored as parsed metadata keyed by SHA-256 hash without raw DER blobs, and `domain_history` extends the latest interval row rather than inserting duplicates when a domain's TLS state has not changed.
- **Explicit schema migrations**: Migrations use `golang-migrate` from `internal/db/migrations/`. `serve-web`, `worker`, and `ingest-toplist` verify `db.ExpectedVersion` on startup and fail fast on drift. Keep `db/schema.sql` synchronized with all migrations.
- **Apex vs. subdomain & shared certificates**: Top-list apex domains fall back to `www.<domain>` when the apex does not answer HTTPS; on-demand submissions preserve exact hostnames. Dashboard metrics report both raw domain counts and deduplicated unique-leaf-certificate counts.
- **Unreachable domain backoff**: DNS/TCP/TLS failures are categorized distinctly and use progressive exponential backoff (up to 90 days) so dead domains do not consume weekly crawl capacity.

## Project Structure

- `main.go` — CLI subcommands, flag/env-var binding, and `PQO_MODE` dispatch.
- `internal/domain/` — Hostname/URL normalization, apex extraction, and SSRF IP/TLD guards.
- `internal/scanner/` — TLS handshake dialer preferring post-quantum KEMs and classifying key exchange & certificate signature algorithms.
- `internal/db/` — PostgreSQL pool, embedded `golang-migrate` runner, and repository queries.
- `internal/worker/` — Single-threaded queue and weekly survey loop.
- `internal/toplist/` — Top-domain list importers (Tranco, Cloudflare Radar, local file).
- `internal/web/` — HTTP server, rate limiter, embedded HTMX templates, and static assets.
- `db/schema.sql` — Canonical full schema reference.
- `docs/` — Jekyll documentation site.

## Required Actions

- Run `go test ./...` and `go build ./...` before committing changes.
- Pair every CLI flag with an environment variable and document it in `docs/`.
- Never modify released migration files; add a new numbered migration pair, bump `db.ExpectedVersion`, and update `db/schema.sql`.
- Never make live network or database calls in unit tests.
- **Public UI copy**: Keep all web portal text focused on the visitor-facing product and survey findings. Do not expose internal implementation details, queue/worker mechanics, probing state internals, or development/feature scaffolding ("how the sausage is made") in public HTML templates—document operational and architectural details in `docs/` instead.
