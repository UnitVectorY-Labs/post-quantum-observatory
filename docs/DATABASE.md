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
- **`domains`**: Canonical domain records tracking apex domain, effective scanned endpoint (`www.` fallback if used), top-list rank, public visibility/consent, current status/error, current `tls_profile` and `chain`, cached PQ support summary (`supported_pq_kex`, `has_pq_kex`, `has_hybrid_pq_kex`, `has_pure_pq_kex`, `pq_kex_probe_status`), and failure backoff schedule.
- **`domain_kex_support`**: Per-algorithm key exchange probe state keyed by `(domain_id, algorithm)`. Tracks whether each PQ algorithm (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-1024`) and classical elliptic-curve group (`X25519`, `P-256`, `P-384`, `P-521`) is `pending`, `supported`, `unsupported`, or `error`, along with HelloRetryRequest status and staggered `next_probe_at` scheduling.
- **`domain_cipher_support`**: Per-cipher-suite and legacy protocol probe state keyed by `(domain_id, cipher_suite)`. Tracks individual support for TLS 1.3 cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) and TLS 1.2 cipher families (`TLS 1.2 (ECDHE)`, `TLS 1.2 (Static RSA)`), along with staggered `next_probe_at` scheduling.
- **`domain_history`**: Change-tracked history intervals `(first_seen_at, last_seen_at, seen_count)`, including `supported_pq_kex`. Repeated identical scans update `last_seen_at` and increment `seen_count` rather than inserting duplicate rows, keeping storage compact while preserving exact transition dates.
- **`scan_queue`**: PostgreSQL-backed job queue for on-demand web submissions.
- **`daily_stats`**: Daily aggregate snapshots for top-list and community submission scopes, including `probed_domains` and per-algorithm `pq_kex_algorithm_counts` JSONB counts.
