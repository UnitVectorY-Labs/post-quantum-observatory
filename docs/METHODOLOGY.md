---
layout: default
title: Methodology
nav_order: 7
---

# Methodology

## Post-Quantum Key Exchange

During every TLS handshake, the scanner offers standardized post-quantum and hybrid key exchange groups ahead of classical curves:

1. `X25519MLKEM768` (Hybrid PQ)
2. `SecP256r1MLKEM768` (Hybrid PQ)
3. `SecP384r1MLKEM1024` (Hybrid PQ)
4. `ML-KEM-1024` (Pure PQ)
5. Classical curves: `X25519`, `P-256`, `P-384`, `P-521`

## Post-Quantum Certificate Signatures

The scanner inspects every certificate in the peer-presented chain and classifies both the signature algorithm and public key algorithm, supporting classical algorithms (`RSA`, `RSA-PSS`, `ECDSA`, `Ed25519`) as well as NIST post-quantum algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and `SLH-DSA` via OID detection).

## Apex vs. Subdomain Handling

Top-domain lists typically enumerate apex domains (`example.com`). When a bare apex domain fails DNS, TCP, or TLS on port 443, the scanner automatically falls back to `www.<domain>` and records the effective endpoint. User-submitted subdomains are always scanned verbatim.

## Shared Certificate Deduplication

Because CDN and hosting providers often serve many domains with a single multi-SAN certificate, the dashboard reports both domain-level percentages and unique-leaf-certificate percentages.

## Failure Backoff

Unreachable domains are categorized (`dns_nxdomain`, `dns_error`, `connect_refused`, `connect_timeout`, `tls_error`, `blocked`) and backed off progressively (1d, 3d, 7d, 14d, 30d, 90d; persistent `dns_nxdomain` jumps to 90d after 3 failures).
