---
layout: default
title: Methodology
nav_order: 7
---

# Methodology

## Multi-Connection Post-Quantum Key Exchange Probing

A single TLS handshake negotiates only one key exchange group—whichever single algorithm the server chooses from the client's offered list. Because most PQ-enabled servers select `X25519MLKEM768` (or prefer a classical curve like `X25519` even when PQ is enabled), a single connection cannot reveal *which* post-quantum algorithms a site supports.

Post Quantum Observatory therefore uses a two-stage, rate-paced approach:

1. **Baseline Handshake**: Performs a standard TLS handshake offering post-quantum and classical groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-1024`, `X25519`, `P-256`, `P-384`, `P-521`) to establish reachability, negotiated TLS version, default preferred key exchange, cipher suite, ALPN, and certificate chain. If the server negotiates TLS 1.2 or older, all TLS 1.3 PQ KEMs are marked unsupported without additional connections.
2. **Staggered Per-Algorithm PQ Probes**: For reachable TLS 1.3 domains, each remaining post-quantum key exchange group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-1024`) is probed individually with a TLS 1.3 ClientHello offering exclusively that group. In the background survey, probes for the same domain are staggered across time (`PQO_PROBE_SPACING`, default `10m`) and interleaved with other domains so no target site receives a burst of connections. On-demand `/inspect` scans and CLI `scan` invocations probe all remaining algorithms with a short delay (`PQO_ONDEMAND_PROBE_DELAY`, default `500ms`).

## Statistics Presentation

- **Per-Algorithm Support (Independent)**: Each PQ algorithm's adoption percentage is computed independently out of reachable top-list domains probed for that algorithm (plus unique-leaf-certificate deduplicated percentages). Because sites can support multiple algorithms, these percentages do not sum to 100%.
- **Supported PQ Algorithm Combinations (Mutually Exclusive)**: Groups fully probed reachable domains by their exact set of supported PQ algorithms (sums to 100%).
- **Default Negotiated Key Exchange**: Shows what servers negotiate by default during the baseline handshake.

## Post-Quantum Certificate Signatures

The scanner inspects every certificate in the peer-presented chain and classifies both the signature algorithm and public key algorithm, supporting classical algorithms (`RSA`, `RSA-PSS`, `ECDSA`, `Ed25519`) as well as NIST post-quantum algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and `SLH-DSA` via OID detection).

## Apex vs. Subdomain Handling

Top-domain lists typically enumerate apex domains (`example.com`). When a bare apex domain fails DNS, TCP, or TLS on port 443, the scanner automatically falls back to `www.<domain>` and records the effective endpoint. User-submitted subdomains are always scanned verbatim.

## Shared Certificate Deduplication

Because CDN and hosting providers often serve many domains with a single multi-SAN certificate, the dashboard reports both domain-level percentages and unique-leaf-certificate percentages.

## Failure Backoff

Unreachable domains are categorized (`dns_nxdomain`, `dns_error`, `connect_refused`, `connect_timeout`, `tls_error`, `blocked`) and backed off progressively (1d, 3d, 7d, 14d, 30d, 90d; persistent `dns_nxdomain` jumps to 90d after 3 failures).
