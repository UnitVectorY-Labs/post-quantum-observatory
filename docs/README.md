---
layout: default
title: Home
nav_order: 1
permalink: /
---

# Post Quantum Observatory

**post-quantum-observatory** surveys TLS post-quantum key exchange and certificate signature algorithm adoption across popular domains on the Internet and provides an on-demand inspection portal backed by PostgreSQL.

## Documentation

- [Web Portal (`serve-web`)](WEB.md) — Running the HTMX web portal and configuring rate limits.
- [Background Worker (`worker`)](WORKER.md) — Single-threaded scanning of queued submissions and weekly survey domains.
- [Database Schema](DATABASE.md) — Storage architecture, deduplication, and change-tracked history.
- [Migrations (`migrate`)](MIGRATE.md) — Managing PostgreSQL schema migrations.
- [Top-List Ingestion (`ingest-toplist`)](TOPLIST.md) — Importing top domains from Tranco, Cloudflare Radar, or a local file.
- [Methodology](METHODOLOGY.md) — How key exchange, certificate signatures, `www.` fallback, shared certificates, and failures are measured.
