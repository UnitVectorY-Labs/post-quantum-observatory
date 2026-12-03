---
layout: default
title: Database Schema
nav_order: 4
---

# Database Schema

Post Quantum Observatory uses PostgreSQL with a normalized, space-efficient schema designed for long-term historical tracking across thousands of domains. The full canonical schema is maintained in `db/schema.sql`.

## Tables

- **`tls_profiles`**: Deduplicated combinations of negotiated TLS version, cipher suite, key exchange group, key exchange PQ class, leaf signature/public key algorithm, chain PQ class, HelloRetryRequest flag, and ALPN. Typically contains only a few dozen rows.
- **`certificates`**: Deduplicated certificate metadata keyed by 32-byte SHA-256 `cert_hash`. Stores subject/issuer fields, public key and signature algorithms, PQ flags, SAN count, and validity timestamps without storing raw DER blobs.
- **`chains`**: Deduplicated presented certificate chains keyed by `chain_hash`, referencing `certificates`.
- **`domains`**: Canonical domain records tracking apex domain, effective scanned endpoint (`www.` fallback if used), top-list rank, public visibility/consent, current status/error, current `tls_profile` and `chain`, and failure backoff schedule.
- **`domain_history`**: Change-tracked history intervals `(first_seen_at, last_seen_at, seen_count)`. Repeated identical scans update `last_seen_at` and increment `seen_count` rather than inserting duplicate rows, keeping storage compact while preserving exact transition dates.
- **`scan_queue`**: PostgreSQL-backed job queue for on-demand web submissions.
- **`daily_stats`**: Daily aggregate snapshots for top-list and community submission scopes.
