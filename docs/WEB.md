---
layout: default
title: Web Portal
nav_order: 2
---

# Web Portal (`serve-web`)

## Synopsis

```bash
post-quantum-observatory serve-web [flags]
# or via container mode environment variable:
PQO_MODE=web post-quantum-observatory
```

## Description

Starts the HTTP web portal built with Go `html/template` and HTMX. The portal serves:

- `/` — Survey overview dashboard with key exchange, certificate signature, public key, TLS version, shared certificate, error, and separate community submission aggregates.
- `/domains` — Searchable, filterable, paginated directory of top domains and opt-in public community submissions.
- `/domain/{host}` — Detailed TLS handshake, certificate chain, and change-tracked algorithm history for a domain.
- `/inspect` — On-demand domain/URL inspection form that enqueues scan jobs in PostgreSQL for the background worker and polls live status via HTMX.
- `/about` — Survey methodology.
- `/healthz` — Plain-text health check endpoint.

## Options & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--listen` | `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `--show-version` | `SHOW_VERSION` | `true` | Display application version in footer |
| `--submit-rate-limit` | `PQO_SUBMIT_RATE_LIMIT` | `10` | Maximum on-demand submissions per client IP per window (`0` disables) |
| `--submit-rate-window` | `PQO_SUBMIT_RATE_WINDOW` | `1h` | Sliding window for submission rate limiting |
| `--domain-cooldown` | `PQO_DOMAIN_COOLDOWN` | `10m` | Minimum interval before the same domain can be re-queued |
| `--stats-cache-ttl` | `PQO_STATS_CACHE_TTL` | `2m` | In-memory cache TTL for home dashboard statistics (`0` disables caching) |
| `--db-host` | `DB_HOST` | `localhost` | PostgreSQL host |
| `--db-port` | `DB_PORT` | `5432` | PostgreSQL port |
| `--db-user` | `DB_USER` | | PostgreSQL user |
| `--db-password` | `DB_PASSWORD` | | PostgreSQL password |
| `--db-name` | `DB_NAME` | | PostgreSQL database name |
| `--db-sslmode` | `DB_SSLMODE` | `disable` | PostgreSQL SSL mode |

## Example

```bash
DB_HOST=localhost DB_USER=pqo DB_PASSWORD=secret DB_NAME=pqo \
  PQO_SUBMIT_RATE_LIMIT=20 PQO_SUBMIT_RATE_WINDOW=1h \
  post-quantum-observatory serve-web
```
