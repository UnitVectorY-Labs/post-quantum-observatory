---
layout: default
title: Top-List Ingestion
nav_order: 6
---

# Top-List Ingestion (`ingest-toplist`)

## Synopsis

```bash
post-quantum-observatory ingest-toplist [flags]
```

## Description

Imports popular domains into the `domains` table (`is_toplist = true`, `is_public = true`) in batches of 500 rows. Existing domains have their rank updated without losing scan history.

## Sources

- `tranco` (default): Downloads the latest Tranco Top 1M ZIP archive and imports the top `--limit` domains (no API key required).
- `cloudflare`: Downloads Cloudflare Radar `ranking_top_10000` (requires `CLOUDFLARE_API_TOKEN`).
- `file`: Reads a local file containing `domain` or `rank,domain` lines.

## Options & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--source` | `PQO_TOPLIST_SOURCE` | `tranco` | Source: `tranco`, `cloudflare`, or `file` |
| `--limit` | | `10000` | Maximum number of domains to import |
| `--file` | | | Local file path when `--source=file` |
| `--url` | | | Override download URL |
| `--cloudflare-token` | `CLOUDFLARE_API_TOKEN` | | Cloudflare Radar bearer token |
