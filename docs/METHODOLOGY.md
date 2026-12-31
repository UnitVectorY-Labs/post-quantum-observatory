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
- **Non-PQ Algorithm Phase-Out**: Separately probes classical key exchange groups (`X25519`, `P-256`, `P-384`, `P-521`) across TLS 1.2/1.3, individual TLS 1.3 cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`), and legacy TLS 1.2 cipher families (`TLS 1.2 (ECDHE)` and `TLS 1.2 (Static RSA)`) to measure how widely non-PQ algorithms remain accepted alongside PQ adoption.
- **Default Negotiated Key Exchange**: Shows what servers negotiate by default during the baseline handshake.

## Post-Quantum Certificate Signatures

The scanner inspects every certificate in the peer-presented chain and classifies both the signature algorithm and public key algorithm, supporting classical algorithms (`RSA`, `RSA-PSS`, `ECDSA`, `Ed25519`, `DSA`) as well as NIST post-quantum algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and `SLH-DSA` via OID detection).

## USG / NIST Accelerated Cryptographic Transition (December 2026)

On December 30, 2026, ODNI, ONCD, NSA, CISA, and NIST published the [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) ([NIST co-publication](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)) alongside NIST's updated [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions) schedule (tracking SP 800-131A Rev. 3).

| Transition Tier | TLS Key Exchange & Protocol | X.509 Certificates | Effective Timeline |
| :--- | :--- | :--- | :--- |
| **PQ Approved** | `ML-KEM` (`ML-KEM-1024`, hybrid `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) | `ML-DSA-44/65/87`, `SLH-DSA` | Acceptable (no end date) |
| **Interim · Through 2028** | `P-384`, `P-521` | `ECDSA-P384`, `ECDSA-P521`, `Ed448`, `RSA ≥ 2048` (SHA-256/384/512) | Acceptable through Dec 31, 2028; Deprecated 2029–2032; Disallowed Jan 1, 2033 |
| **Deprecated · Post-2027** | Standalone `X25519`, `P-256`, `P-224` | `ECDSA-P256`, `ECDSA-P224`, `Ed25519` | Deprecated Dec 30, 2026; Disallowed after Dec 31, 2027 |
| **Disallowed** | `TLS 1.2 (Static RSA)` (non-SP 800-56B), `TLS 1.0/1.1` | `DSA`, `RSA < 2048`, `ECDSA-P192`, `SHA-1` / `MD5` signatures | Disallowed immediately |

Key classification rules applied on the dashboard and per-domain views:

- **Hybrid ML-KEM Carve-Out**: NIST explicitly permits deprecated classical curves (`X25519`, `P-256`) after December 31, 2027 when used as one component inside an approved composite (hybrid) key establishment paired with `ML-KEM`. Hybrid PQ key exchanges are therefore classified as `PQ Approved`, while standalone `X25519` and `P-256` fallbacks are tracked as `Deprecated · Post-2027`.
- **Full Presented Chain Inspection**: Intermediate certificates in `chains.cert_hashes` are evaluated alongside leaf certificates for `<384-bit` elliptic curves (`ECDSA-P256`, `ECDSA-P224`, `Ed25519`) so both leaf-level and CA-intermediate exposure are visible.
- **Certificate Authority Distribution**: Aggregates the top certificate authorities by leaf key type (`ECDSA-P256`, `ECDSA-P384`/`P-521`, `RSA ≥ 2048`) and non-leaf `<384-bit` ECC intermediate prevalence.

## NSA CNSA 2.0 Readiness

The U.S. National Security Agency's **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** specifies post-quantum algorithms to replace classical RSA, Diffie-Hellman, and elliptic curve cryptography (ECC) for National Security Systems. Official references:

- [NSA CNSA 2.0 and Quantum Computing FAQ (PDF)](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [IETF Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3 (`draft-becker-cnsa2-tls-profile`)](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/)

| Component | CNSA 2.0 Requirement | Standard |
| :--- | :--- | :--- |
| Protocol Version | `TLS 1.3` only | RFC 8446 |
| Symmetric Cipher Suite | `TLS_AES_256_GCM_SHA384` only | RFC 8446 |
| Key Exchange (KEM) | `ML-KEM-1024` | NIST FIPS 203 |
| Digital Signatures & Certificates | `ML-DSA-87` | NIST FIPS 204 |

### Presence vs. Absence and Crawl Measurement Scope

Strict CNSA 2.0 compliance requires both the **presence** of the approved algorithms above and the **absence** (rejection) of non-CNSA protocol versions, cipher suites, key exchanges, and signatures. Because public websites must remain accessible to mainstream browsers, enforcing strict exclusivity is rare on the public Internet.

Using existing crawl data, the dashboard reports **observed CNSA 2.0 readiness** across reachable top-list domains (both domain-level and unique-leaf-certificate deduplicated):

1. **Protocol Version**: Baseline handshake negotiated `TLS 1.3`.
2. **Negotiated Cipher Suite**: Baseline handshake negotiated `TLS_AES_256_GCM_SHA384` over `TLS 1.3`. Note that Go's `crypto/tls` TLS 1.3 ClientHello offers `TLS_AES_128_GCM_SHA256` ahead of `TLS_AES_256_GCM_SHA384` on AES-NI hardware (and does not expose TLS 1.3 cipher ordering in `tls.Config`), so servers that select `TLS_AES_256_GCM_SHA384` are actively preferring or requiring it, whereas servers honoring client order negotiate `TLS_AES_128_GCM_SHA256` and are not counted as negotiating the CNSA 2.0 cipher suite.
3. **Key Exchange (KEM)**: `ML-KEM-1024` observed as supported (via baseline handshake or per-algorithm probe).
4. **Leaf Certificate Signature & Key**: Presented leaf certificate uses `ML-DSA-87` for both signature algorithm and public key.
5. **All CNSA 2.0 Criteria Observed**: All four criteria satisfied simultaneously. The crawler does not probe to confirm rejection of legacy TLS 1.2 or classical fallback options.

## Apex vs. Subdomain Handling

Top-domain lists typically enumerate apex domains (`example.com`). When a bare apex domain fails DNS, TCP, or TLS on port 443, the scanner automatically falls back to `www.<domain>` and records the effective endpoint. User-submitted subdomains are always scanned verbatim.

## Shared Certificate Deduplication

Because CDN and hosting providers often serve many domains with a single multi-SAN certificate, the dashboard reports both domain-level percentages and unique-leaf-certificate percentages.

## Failure Backoff

Unreachable domains are categorized (`dns_nxdomain`, `dns_error`, `connect_refused`, `connect_timeout`, `tls_error`, `blocked`) and backed off progressively (1d, 3d, 7d, 14d, 30d, 90d; persistent `dns_nxdomain` jumps to 90d after 3 failures).
