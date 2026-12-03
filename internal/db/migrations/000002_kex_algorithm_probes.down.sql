ALTER TABLE daily_stats
    DROP COLUMN IF EXISTS pq_kex_algorithm_counts,
    DROP COLUMN IF EXISTS probed_domains;

ALTER TABLE domain_history
    DROP COLUMN IF EXISTS supported_pq_kex;

DROP INDEX IF EXISTS idx_domains_pq_kex_probe_status;
DROP INDEX IF EXISTS idx_domains_supported_pq_kex;

ALTER TABLE domains
    DROP COLUMN IF EXISTS pq_kex_probe_status,
    DROP COLUMN IF EXISTS has_pure_pq_kex,
    DROP COLUMN IF EXISTS has_hybrid_pq_kex,
    DROP COLUMN IF EXISTS has_pq_kex,
    DROP COLUMN IF EXISTS supported_pq_kex;

DROP TABLE IF EXISTS domain_kex_support;
