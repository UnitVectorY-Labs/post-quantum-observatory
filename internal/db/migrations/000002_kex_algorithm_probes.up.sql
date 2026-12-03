-- Per-algorithm post-quantum key exchange probing and support tracking

CREATE TABLE domain_kex_support (
    domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL,
    pq_class TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    supported BOOLEAN NOT NULL DEFAULT FALSE,
    hello_retry_request BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT NOT NULL DEFAULT '',
    last_probed_at TIMESTAMPTZ,
    next_probe_at TIMESTAMPTZ,
    PRIMARY KEY (domain_id, algorithm)
);

CREATE INDEX idx_domain_kex_support_next_probe
    ON domain_kex_support (next_probe_at ASC NULLS FIRST, domain_id ASC)
    WHERE status = 'pending';
CREATE INDEX idx_domain_kex_support_alg_status
    ON domain_kex_support (algorithm, status, supported);

ALTER TABLE domains
    ADD COLUMN supported_pq_kex TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN has_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN has_hybrid_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN has_pure_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN pq_kex_probe_status TEXT NOT NULL DEFAULT 'pending';

CREATE INDEX idx_domains_supported_pq_kex ON domains USING GIN (supported_pq_kex);
CREATE INDEX idx_domains_pq_kex_probe_status ON domains (pq_kex_probe_status);

ALTER TABLE domain_history
    ADD COLUMN supported_pq_kex TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE daily_stats
    ADD COLUMN probed_domains INT NOT NULL DEFAULT 0,
    ADD COLUMN pq_kex_algorithm_counts JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Backfill domain PQ summary fields from existing baseline scans
UPDATE domains d
SET
    supported_pq_kex = CASE
        WHEN p.key_exchange IN ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'ML-KEM-1024')
            THEN ARRAY[p.key_exchange]
        ELSE '{}'
    END,
    has_pq_kex = p.kex_pq_class IN ('hybrid_pq', 'pure_pq'),
    has_hybrid_pq_kex = (p.kex_pq_class = 'hybrid_pq'),
    has_pure_pq_kex = (p.kex_pq_class = 'pure_pq'),
    pq_kex_probe_status = CASE
        WHEN p.tls_version != 'TLS 1.3' THEN 'complete'
        WHEN p.key_exchange IN ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'ML-KEM-1024') THEN 'partial'
        ELSE 'pending'
    END
FROM tls_profiles p
WHERE d.current_profile_id = p.id
  AND d.current_status = 'ok';

-- Backfill history supported_pq_kex from existing baseline profiles
UPDATE domain_history h
SET supported_pq_kex = ARRAY[p.key_exchange]
FROM tls_profiles p
WHERE h.profile_id = p.id
  AND p.key_exchange IN ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'ML-KEM-1024');

-- Seed per-algorithm PQ probes for already-scanned reachable domains so the worker
-- probes all 4 algorithms smoothly without waiting for the next weekly rescan
INSERT INTO domain_kex_support (
    domain_id, algorithm, pq_class, status, supported, hello_retry_request, error_message, last_probed_at, next_probe_at
)
SELECT
    d.id,
    alg.name,
    alg.pq_class,
    CASE
        WHEN p.tls_version != 'TLS 1.3' THEN 'unsupported'
        WHEN p.key_exchange = alg.name THEN 'supported'
        ELSE 'pending'
    END,
    CASE
        WHEN p.tls_version = 'TLS 1.3' AND p.key_exchange = alg.name THEN TRUE
        ELSE FALSE
    END,
    CASE
        WHEN p.tls_version = 'TLS 1.3' AND p.key_exchange = alg.name THEN p.hello_retry_request
        ELSE FALSE
    END,
    CASE
        WHEN p.tls_version != 'TLS 1.3' THEN 'server negotiated ' || p.tls_version || ' (TLS 1.3 required for PQ KEMs)'
        ELSE ''
    END,
    CASE
        WHEN p.tls_version != 'TLS 1.3' OR p.key_exchange = alg.name THEN d.last_scanned_at
        ELSE NULL
    END,
    CASE
        WHEN p.tls_version = 'TLS 1.3' AND p.key_exchange != alg.name
            THEN NOW() + ((alg.ord - 1) * INTERVAL '5 minutes')
        ELSE NULL
    END
FROM domains d
JOIN tls_profiles p ON p.id = d.current_profile_id
CROSS JOIN (
    VALUES
        (1, 'X25519MLKEM768', 'hybrid_pq'),
        (2, 'SecP256r1MLKEM768', 'hybrid_pq'),
        (3, 'SecP384r1MLKEM1024', 'hybrid_pq'),
        (4, 'ML-KEM-1024', 'pure_pq')
) AS alg(ord, name, pq_class)
WHERE d.current_status = 'ok'
ON CONFLICT (domain_id, algorithm) DO NOTHING;
