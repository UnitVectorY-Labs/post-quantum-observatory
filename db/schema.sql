-- Post Quantum Observatory initial schema

CREATE TABLE tls_profiles (
    id SERIAL PRIMARY KEY,
    tls_version TEXT NOT NULL,
    cipher_suite TEXT NOT NULL,
    key_exchange TEXT NOT NULL,
    kex_pq_class TEXT NOT NULL,
    leaf_sig_alg TEXT NOT NULL,
    leaf_key_alg TEXT NOT NULL,
    leaf_key_bits INT NOT NULL DEFAULT 0,
    chain_sig_pq_class TEXT NOT NULL,
    hello_retry_request BOOLEAN NOT NULL DEFAULT FALSE,
    alpn TEXT NOT NULL DEFAULT '',
    UNIQUE (
        tls_version,
        cipher_suite,
        key_exchange,
        kex_pq_class,
        leaf_sig_alg,
        leaf_key_alg,
        leaf_key_bits,
        chain_sig_pq_class,
        hello_retry_request,
        alpn
    )
);

CREATE TABLE certificates (
    cert_hash BYTEA PRIMARY KEY,
    subject_cn TEXT NOT NULL DEFAULT '',
    issuer_cn TEXT NOT NULL DEFAULT '',
    issuer_org TEXT NOT NULL DEFAULT '',
    public_key_alg TEXT NOT NULL,
    public_key_bits INT NOT NULL DEFAULT 0,
    signature_alg TEXT NOT NULL,
    is_pq_key BOOLEAN NOT NULL DEFAULT FALSE,
    is_pq_sig BOOLEAN NOT NULL DEFAULT FALSE,
    san_count INT NOT NULL DEFAULT 0,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_certificates_issuer_org ON certificates (issuer_org);
CREATE INDEX idx_certificates_sig_alg ON certificates (signature_alg);

CREATE TABLE chains (
    chain_hash BYTEA PRIMARY KEY,
    leaf_cert_hash BYTEA NOT NULL REFERENCES certificates(cert_hash),
    cert_hashes BYTEA[] NOT NULL,
    depth SMALLINT NOT NULL,
    chain_sig_pq_class TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_chains_leaf_cert_hash ON chains (leaf_cert_hash);

CREATE TABLE domains (
    id BIGSERIAL PRIMARY KEY,
    host TEXT NOT NULL UNIQUE,
    apex_domain TEXT NOT NULL,
    effective_host TEXT NOT NULL DEFAULT '',
    used_www_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    is_toplist BOOLEAN NOT NULL DEFAULT FALSE,
    toplist_rank INT,
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    public_consent BOOLEAN NOT NULL DEFAULT FALSE,
    source TEXT NOT NULL DEFAULT 'toplist',
    current_status TEXT NOT NULL DEFAULT 'pending',
    current_error TEXT NOT NULL DEFAULT '',
    current_profile_id INT REFERENCES tls_profiles(id),
    current_chain_hash BYTEA REFERENCES chains(chain_hash),
    current_leaf_cert_hash BYTEA,
    supported_pq_kex TEXT[] NOT NULL DEFAULT '{}',
    has_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    has_hybrid_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    has_pure_pq_kex BOOLEAN NOT NULL DEFAULT FALSE,
    pq_kex_probe_status TEXT NOT NULL DEFAULT 'pending',
    last_scanned_at TIMESTAMPTZ,
    next_scan_at TIMESTAMPTZ,
    consecutive_failures INT NOT NULL DEFAULT 0,
    total_scans INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_domains_next_scan ON domains (is_toplist, next_scan_at ASC NULLS FIRST, toplist_rank ASC NULLS LAST);
CREATE INDEX idx_domains_public_rank ON domains (is_public, is_toplist DESC, toplist_rank ASC NULLS LAST, host ASC);
CREATE INDEX idx_domains_apex ON domains (apex_domain);
CREATE INDEX idx_domains_status ON domains (current_status);
CREATE INDEX idx_domains_profile ON domains (current_profile_id) WHERE current_profile_id IS NOT NULL;
CREATE INDEX idx_domains_leaf_cert ON domains (current_leaf_cert_hash) WHERE current_leaf_cert_hash IS NOT NULL;
CREATE INDEX idx_domains_supported_pq_kex ON domains USING GIN (supported_pq_kex);
CREATE INDEX idx_domains_pq_kex_probe_status ON domains (pq_kex_probe_status);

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

CREATE TABLE domain_history (
    id BIGSERIAL PRIMARY KEY,
    domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    effective_host TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    profile_id INT REFERENCES tls_profiles(id),
    chain_hash BYTEA REFERENCES chains(chain_hash),
    supported_pq_kex TEXT[] NOT NULL DEFAULT '{}',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    seen_count INT NOT NULL DEFAULT 1
);

CREATE INDEX idx_domain_history_domain_latest ON domain_history (domain_id, last_seen_at DESC, id DESC);

CREATE TABLE scan_queue (
    id BIGSERIAL PRIMARY KEY,
    host TEXT NOT NULL,
    public_consent BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'pending',
    domain_id BIGINT REFERENCES domains(id) ON DELETE SET NULL,
    error_message TEXT NOT NULL DEFAULT '',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE INDEX idx_scan_queue_pending ON scan_queue (status, requested_at ASC) WHERE status = 'pending';
CREATE INDEX idx_scan_queue_host_recent ON scan_queue (host, requested_at DESC);

CREATE TABLE daily_stats (
    stat_date DATE NOT NULL,
    scope TEXT NOT NULL,
    total_domains INT NOT NULL DEFAULT 0,
    scanned_domains INT NOT NULL DEFAULT 0,
    reachable_domains INT NOT NULL DEFAULT 0,
    pq_kex_domains INT NOT NULL DEFAULT 0,
    hybrid_pq_kex_domains INT NOT NULL DEFAULT 0,
    pure_pq_kex_domains INT NOT NULL DEFAULT 0,
    pq_sig_domains INT NOT NULL DEFAULT 0,
    unique_leaf_certs INT NOT NULL DEFAULT 0,
    unique_leaf_certs_pq_kex INT NOT NULL DEFAULT 0,
    unreachable_domains INT NOT NULL DEFAULT 0,
    probed_domains INT NOT NULL DEFAULT 0,
    pq_kex_algorithm_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (stat_date, scope)
);
