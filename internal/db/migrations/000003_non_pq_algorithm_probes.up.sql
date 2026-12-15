-- Classical key exchange and cipher suite phase-out probing

CREATE TABLE domain_cipher_support (
    domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    cipher_suite TEXT NOT NULL,
    tls_version TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    supported BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT NOT NULL DEFAULT '',
    last_probed_at TIMESTAMPTZ,
    next_probe_at TIMESTAMPTZ,
    PRIMARY KEY (domain_id, cipher_suite)
);

CREATE INDEX idx_domain_cipher_support_next_probe
    ON domain_cipher_support (next_probe_at ASC NULLS FIRST, domain_id ASC)
    WHERE status = 'pending';
CREATE INDEX idx_domain_cipher_support_cipher_status
    ON domain_cipher_support (cipher_suite, status, supported);

-- Seed classical key exchange probes for already-scanned reachable domains
INSERT INTO domain_kex_support (
    domain_id, algorithm, pq_class, status, supported, hello_retry_request, error_message, last_probed_at, next_probe_at
)
SELECT
    d.id,
    alg.name,
    'classical',
    CASE
        WHEN p.key_exchange = alg.name THEN 'supported'
        ELSE 'pending'
    END,
    CASE
        WHEN p.key_exchange = alg.name THEN TRUE
        ELSE FALSE
    END,
    CASE
        WHEN p.key_exchange = alg.name THEN p.hello_retry_request
        ELSE FALSE
    END,
    '',
    CASE
        WHEN p.key_exchange = alg.name THEN d.last_scanned_at
        ELSE NULL
    END,
    CASE
        WHEN p.key_exchange != alg.name
            THEN NOW() + ((alg.ord + 3) * INTERVAL '5 minutes')
        ELSE NULL
    END
FROM domains d
JOIN tls_profiles p ON p.id = d.current_profile_id
CROSS JOIN (
    VALUES
        (1, 'X25519'),
        (2, 'P-256'),
        (3, 'P-384'),
        (4, 'P-521')
) AS alg(ord, name)
WHERE d.current_status = 'ok'
ON CONFLICT (domain_id, algorithm) DO NOTHING;

-- Seed cipher suite & legacy protocol probes for already-scanned reachable domains
INSERT INTO domain_cipher_support (
    domain_id, cipher_suite, tls_version, category, status, supported, error_message, last_probed_at, next_probe_at
)
SELECT
    d.id,
    cs.name,
    cs.tls_version,
    cs.category,
    CASE
        WHEN p.tls_version = 'TLS 1.3' AND p.cipher_suite = cs.name THEN 'supported'
        WHEN p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (ECDHE)' AND p.cipher_suite LIKE 'TLS_ECDHE_%' THEN 'supported'
        WHEN p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (Static RSA)' AND p.cipher_suite LIKE 'TLS_RSA_%' THEN 'supported'
        WHEN cs.tls_version = 'TLS 1.3' AND p.tls_version != 'TLS 1.3' THEN 'unsupported'
        ELSE 'pending'
    END,
    CASE
        WHEN p.tls_version = 'TLS 1.3' AND p.cipher_suite = cs.name THEN TRUE
        WHEN p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (ECDHE)' AND p.cipher_suite LIKE 'TLS_ECDHE_%' THEN TRUE
        WHEN p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (Static RSA)' AND p.cipher_suite LIKE 'TLS_RSA_%' THEN TRUE
        ELSE FALSE
    END,
    CASE
        WHEN cs.tls_version = 'TLS 1.3' AND p.tls_version != 'TLS 1.3'
            THEN 'server negotiated ' || p.tls_version || ' (TLS 1.3 not supported)'
        ELSE ''
    END,
    CASE
        WHEN (p.tls_version = 'TLS 1.3' AND p.cipher_suite = cs.name)
          OR (p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (ECDHE)' AND p.cipher_suite LIKE 'TLS_ECDHE_%')
          OR (p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (Static RSA)' AND p.cipher_suite LIKE 'TLS_RSA_%')
          OR (cs.tls_version = 'TLS 1.3' AND p.tls_version != 'TLS 1.3')
            THEN d.last_scanned_at
        ELSE NULL
    END,
    CASE
        WHEN NOT (
            (p.tls_version = 'TLS 1.3' AND p.cipher_suite = cs.name)
            OR (p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (ECDHE)' AND p.cipher_suite LIKE 'TLS_ECDHE_%')
            OR (p.tls_version = 'TLS 1.2' AND cs.name = 'TLS 1.2 (Static RSA)' AND p.cipher_suite LIKE 'TLS_RSA_%')
            OR (cs.tls_version = 'TLS 1.3' AND p.tls_version != 'TLS 1.3')
        )
            THEN NOW() + ((cs.ord + 7) * INTERVAL '5 minutes')
        ELSE NULL
    END
FROM domains d
JOIN tls_profiles p ON p.id = d.current_profile_id
CROSS JOIN (
    VALUES
        (1, 'TLS_AES_256_GCM_SHA384',       'TLS 1.3', 'cnsa2'),
        (2, 'TLS_CHACHA20_POLY1305_SHA256', 'TLS 1.3', 'tls13_256'),
        (3, 'TLS_AES_128_GCM_SHA256',       'TLS 1.3', 'tls13_128'),
        (4, 'TLS 1.2 (ECDHE)',              'TLS 1.2', 'tls12_ecdhe'),
        (5, 'TLS 1.2 (Static RSA)',         'TLS 1.2', 'tls12_rsa')
) AS cs(ord, name, tls_version, category)
WHERE d.current_status = 'ok'
ON CONFLICT (domain_id, cipher_suite) DO NOTHING;
