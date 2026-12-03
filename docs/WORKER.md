---
layout: default
title: Background Worker
nav_order: 3
---

# Background Worker (`worker`)

## Synopsis

```bash
post-quantum-observatory worker [flags]
# or via container mode environment variable:
PQO_MODE=worker post-quantum-observatory
```

## Description

Runs a strictly single-threaded background worker that scans **one domain at a time**:

1. **On-demand queue priority**: Checks PostgreSQL `scan_queue` using `FOR UPDATE SKIP LOCKED` and processes user-submitted domains immediately.
2. **Weekly survey crawl**: When no queued jobs are pending, selects the next due top-list domain (`next_scan_at IS NULL OR next_scan_at <= NOW()`), performs a TLS handshake inspection, records the result and any history change, and schedules the next scan (default 7 days for reachable domains, or progressive exponential backoff up to 90 days for failing domains).
3. **Daily statistics**: Periodically refreshes the `daily_stats` snapshot table for both top-list and community submission scopes.

## Options & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--scan-interval` | `PQO_SCAN_INTERVAL` | `1s` | Delay between background survey scans |
| `--idle-interval` | `PQO_IDLE_INTERVAL` | `5s` | Sleep interval when no domains are due |
| `--rescan-days` | `PQO_RESCAN_DAYS` | `7` | Rescan interval in days for reachable domains |
| `--scan-timeout` | `PQO_SCAN_TIMEOUT` | `10s` | Per-domain DNS/TCP/TLS timeout |
| `--max-toplist-rank` | `PQO_MAX_TOPLIST_RANK` | `0` | Maximum top-list rank to crawl (`0` = unlimited; useful for capping non-production environments) |
| `--verbose` | `PQO_VERBOSE` | `false` | Enable debug logging |
| `--db-*` | `DB_*` | | PostgreSQL connection settings |
