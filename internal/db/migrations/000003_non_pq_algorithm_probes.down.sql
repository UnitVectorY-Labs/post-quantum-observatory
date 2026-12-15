-- Roll back classical key exchange and cipher suite phase-out probing

DROP TABLE IF EXISTS domain_cipher_support;

DELETE FROM domain_kex_support WHERE pq_class = 'classical';
