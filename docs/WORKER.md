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

Runs a strictly single-threaded background worker that performs **one TLS connection at a time**:

1. **On-demand queue priority**: Checks PostgreSQL `scan_queue` using `FOR UPDATE SKIP LOCKED` and processes user-submitted domains immediately using `ScanWithProbes` (baseline + gently paced per-algorithm PQ probes).
2. **Staggered per-algorithm PQ probes**: Picks the next due probe from `domain_kex_support` (`status = 'pending' AND next_probe_at <= NOW()`), opens one TLS 1.3 connection offering exclusively that PQ algorithm, updates `domain_kex_support`, recomputes the domain's `supported_pq_kex` summary, and updates `domain_history`.
3. **Weekly survey baseline crawl**: When no queued jobs or due PQ probes are ready, selects the next due top-list domain (`next_scan_at IS NULL OR next_scan_at <= NOW()`), performs a baseline TLS handshake inspection, records the certificate chain and default negotiated group, schedules staggered PQ probes at `+1x, +2x, +3x PQO_PROBE_SPACING` for TLS 1.3 hosts, and schedules the next weekly rescan (default 7 days for reachable domains, or progressive exponential backoff up to 90 days for failing domains).
4. **Daily statistics**: Periodically refreshes the `daily_stats` snapshot table (including per-algorithm PQ counts) for both top-list and community submission scopes.

## Options & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--scan-interval` | `PQO_SCAN_INTERVAL` | `1s` | Delay between background scans and staggered probes |
| `--idle-interval` | `PQO_IDLE_INTERVAL` | `5s` | Sleep interval when no domains or probes are due |
| `--rescan-days` | `PQO_RESCAN_DAYS` | `7` | Rescan interval in days for reachable domains |
| `--scan-timeout` | `PQO_SCAN_TIMEOUT` | `10s` | Per-connection DNS/TCP/TLS timeout |
| `--probe-spacing` | `PQO_PROBE_SPACING` | `10m` | Minimum spacing between staggered PQ algorithm probes to the same domain |
| `--ondemand-probe-delay` | `PQO_ONDEMAND_PROBE_DELAY` | `500ms` | Delay between sequential PQ probes during on-demand `/inspect` scans |
| `--stats-refresh-interval` | `PQO_STATS_REFRESH_INTERVAL` | `15m` | Minimum interval between `daily_stats` snapshot refreshes |
| `--max-toplist-rank` | `PQO_MAX_TOPLIST_RANK` | `0` | Maximum top-list rank to crawl (`0` = unlimited; useful for capping non-production environments) |
| `--verbose` | `PQO_VERBOSE` | `false` | Enable debug logging |
| `--db-*` | `DB_*` | | PostgreSQL connection settings |
