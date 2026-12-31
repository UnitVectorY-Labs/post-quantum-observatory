package db

import (
	"context"
	"fmt"
	"strings"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/scanner"
)

// TransitionCriterionRow holds domain and unique-certificate counts for one
// readiness criterion under the Dec 30, 2026 USG Follow-Up Joint Statement and
// NIST Cryptographic Algorithm Transitions schedule.
type TransitionCriterionRow struct {
	Key         string
	Requirement string
	Guidance    string
	StatusClass string
	DomainCount int
	UniqueCerts int
	DomainPct   float64
	CertPct     float64
}

// TransitionExposureRow holds mutually exclusive domain and unique-certificate
// counts for the Default KEX × Leaf Certificate 2027 exposure matrix.
type TransitionExposureRow struct {
	Key         string
	Label       string
	Description string
	StatusClass string
	DomainCount int
	UniqueCerts int
	DomainPct   float64
	CertPct     float64
}

// CATransitionRow summarizes leaf public key and intermediate <384-bit ECC
// exposure for a top Certificate Authority observed in the survey.
type CATransitionRow struct {
	IssuerOrg        string
	DomainCount      int
	P256Count        int
	P256Pct          float64
	P384Count        int
	P384Pct          float64
	RSACount         int
	RSAPct           float64
	PQCount          int
	PQPct            float64
	NonLeafP256Count int
	NonLeafP256Pct   float64
}

// DomainTransitionSummary summarizes a single domain's posture under the
// Dec 30, 2026 USG Follow-Up Joint Statement and NIST transition schedule.
type DomainTransitionSummary struct {
	OverallStatus         string
	OverallLabel          string
	DefaultKexStatus      string
	DefaultKexNote        string
	KexFallbackStatus     string
	KexFallbackNote       string
	LeafCertStatus        string
	LeafCertNote          string
	ChainStatus           string
	ChainNote             string
	LegacyTransportStatus string
	LegacyTransportNote   string
}

type nistTransitionCounts struct {
	DefaultKexSafeDomains   int
	DefaultKexSafeCerts     int
	LeafSafeDomains         int
	LeafSafeCerts           int
	ChainCleanDomains       int
	ChainCleanCerts         int
	CombinedSafeDomains     int
	CombinedSafeCerts       int
	NoLegacyDomains         int
	NoLegacyCerts           int
	StaticRSAProbedDomains  int
	StaticRSAProbedCerts    int
	NoWeakFallbackDomains   int
	NoWeakFallbackCerts     int
	DisallowedDomains       int
	DisallowedCerts         int
	Safe2028Domains         int
	Safe2028Certs           int
	Leaf2027Domains         int
	Leaf2027Certs           int
	Kex2027Domains          int
	Kex2027Certs            int
	Both2027Domains         int
	Both2027Certs           int
}

func buildNISTTransitionRows(c nistTransitionCounts, totalDomains, totalCerts int) ([]TransitionCriterionRow, []TransitionExposureRow) {
	pct := func(num, den int) float64 {
		if den <= 0 {
			return 0
		}
		return float64(num) * 100.0 / float64(den)
	}

	makeCriterion := func(key, req, guidance, statusClass string, doms, domDen, certs, certDen int) TransitionCriterionRow {
		return TransitionCriterionRow{
			Key:         key,
			Requirement: req,
			Guidance:    guidance,
			StatusClass: statusClass,
			DomainCount: doms,
			UniqueCerts: certs,
			DomainPct:   pct(doms, domDen),
			CertPct:     pct(certs, certDen),
		}
	}

	legacyDomDen := totalDomains
	legacyCertDen := totalCerts
	if c.StaticRSAProbedDomains > 0 {
		legacyDomDen = c.StaticRSAProbedDomains
		legacyCertDen = c.StaticRSAProbedCerts
	}

	criteria := []TransitionCriterionRow{
		makeCriterion(
			"default_kex",
			"Default Key Exchange Safe Past 2027",
			"Hybrid/Pure PQ or Interim P-384 / P-521",
			scanner.NISTStatusPQApproved,
			c.DefaultKexSafeDomains, totalDomains, c.DefaultKexSafeCerts, totalCerts,
		),
		makeCriterion(
			"leaf_cert",
			"Leaf Certificate Safe Past 2027",
			"PQ or Interim ECDSA-P384 / P-521 / RSA ≥ 2048 (non-SHA-1)",
			scanner.NISTStatusInterim2028,
			c.LeafSafeDomains, totalDomains, c.LeafSafeCerts, totalCerts,
		),
		makeCriterion(
			"chain_ecc",
			"Presented Chain Free of <384-bit ECC",
			"No ECDSA-P256 / P-224 / Ed25519 in leaf or intermediates",
			scanner.NISTStatusInterim2028,
			c.ChainCleanDomains, totalDomains, c.ChainCleanCerts, totalCerts,
		),
		makeCriterion(
			"combined_2027",
			"Default KEX & Leaf Cert Combined Safe Past 2027",
			"Clears both Dec 31, 2027 <384-bit ECC cutoffs",
			scanner.NISTStatusPQApproved,
			c.CombinedSafeDomains, totalDomains, c.CombinedSafeCerts, totalCerts,
		),
		makeCriterion(
			"no_disallowed_legacy",
			"No Disallowed Legacy Transport or Leaf",
			"No TLS 1.2 Static RSA, TLS 1.0/1.1, RSA < 2048, DSA, or SHA-1 leaf",
			scanner.NISTStatusInterim2028,
			c.NoLegacyDomains, legacyDomDen, c.NoLegacyCerts, legacyCertDen,
		),
		makeCriterion(
			"no_weak_ecc_fallback",
			"Standalone <384-bit ECC KEX Fallbacks Disabled",
			"Both standalone P-256 and X25519 rejected",
			scanner.NISTStatusPQApproved,
			c.NoWeakFallbackDomains, totalDomains, c.NoWeakFallbackCerts, totalCerts,
		),
	}

	makeExposure := func(key, label, desc, statusClass string, doms, certs int) TransitionExposureRow {
		return TransitionExposureRow{
			Key:         key,
			Label:       label,
			Description: desc,
			StatusClass: statusClass,
			DomainCount: doms,
			UniqueCerts: certs,
			DomainPct:   pct(doms, totalDomains),
			CertPct:     pct(certs, totalCerts),
		}
	}

	exposure := []TransitionExposureRow{
		makeExposure(
			"safe_2028",
			"Safe Through 2028 (Default KEX & Leaf)",
			"PQ or P-384/P-521 default KEX with PQ, ECDSA-P384/P-521, or RSA ≥ 2048 leaf",
			scanner.NISTStatusPQApproved,
			c.Safe2028Domains, c.Safe2028Certs,
		),
		makeExposure(
			"leaf_2027",
			"KEX Safe, Leaf Exposed to 2027 Cutoff",
			"PQ or P-384/P-521 default KEX with deprecated ECDSA-P256 / Ed25519 leaf",
			scanner.NISTStatusDeprecated2027,
			c.Leaf2027Domains, c.Leaf2027Certs,
		),
		makeExposure(
			"kex_2027",
			"Leaf Safe, Default KEX Exposed to 2027 Cutoff",
			"Standalone X25519 / P-256 default KEX with ECDSA-P384 / RSA ≥ 2048 leaf",
			scanner.NISTStatusDeprecated2027,
			c.Kex2027Domains, c.Kex2027Certs,
		),
		makeExposure(
			"both_2027",
			"Both Default KEX & Leaf Exposed to 2027 Cutoff",
			"Standalone X25519 / P-256 default KEX with ECDSA-P256 / Ed25519 leaf",
			scanner.NISTStatusDisallowed,
			c.Both2027Domains, c.Both2027Certs,
		),
	}
	if c.DisallowedDomains > 0 {
		exposure = append(exposure, makeExposure(
			"disallowed",
			"Immediate Mitigation Required",
			"RSA < 2048, DSA, ECDSA-P192, SHA-1 leaf signature, or legacy static RSA KEX",
			scanner.NISTStatusDisallowed,
			c.DisallowedDomains, c.DisallowedCerts,
		))
	}

	return criteria, exposure
}

func (r *Repository) queryNISTTransitionReadiness(ctx context.Context, totalDomains, totalCerts int) ([]TransitionCriterionRow, []TransitionExposureRow, error) {
	if totalDomains <= 0 {
		return nil, nil, nil
	}

	var c nistTransitionCounts
	err := r.db.QueryRowContext(ctx, `
		WITH toplist_ok AS (
			SELECT
				d.id,
				d.current_leaf_cert_hash,
				d.current_chain_hash,
				p.tls_version,
				p.key_exchange,
				p.kex_pq_class,
				p.leaf_sig_alg,
				p.leaf_key_alg,
				p.leaf_key_bits,
				(p.kex_pq_class IN ('hybrid_pq', 'pure_pq') OR p.key_exchange IN ('P-384', 'P-521')) AS kex_safe_2027,
				(p.kex_pq_class = 'legacy' OR p.key_exchange = 'None (RSA/Static)') AS kex_disallowed,
				(
					p.leaf_key_alg = 'ECDSA-P192'
					OR p.leaf_key_alg LIKE 'DSA%'
					OR (p.leaf_key_alg LIKE 'RSA-%' AND p.leaf_key_bits > 0 AND p.leaf_key_bits < 2048)
					OR p.leaf_sig_alg IN ('RSA-SHA1', 'ECDSA-SHA1', 'DSA-SHA1', 'DSA-SHA256', 'MD5-RSA', 'MD2-RSA')
				) AS leaf_disallowed,
				(
					p.leaf_key_alg LIKE 'ML-DSA%'
					OR p.leaf_key_alg LIKE 'SLH-DSA%'
					OR p.leaf_key_alg IN ('ECDSA-P384', 'ECDSA-P521', 'Ed448')
					OR (p.leaf_key_alg LIKE 'RSA-%' AND p.leaf_key_bits >= 2048)
				) AS leaf_key_safe_2027
			FROM domains d
			JOIN tls_profiles p ON p.id = d.current_profile_id
			WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		),
		active_chains AS (
			SELECT DISTINCT current_chain_hash AS chain_hash
			FROM toplist_ok
			WHERE current_chain_hash IS NOT NULL
		),
		weak_chain AS (
			SELECT DISTINCT ch.chain_hash
			FROM active_chains ac
			JOIN chains ch ON ch.chain_hash = ac.chain_hash
			CROSS JOIN LATERAL unnest(ch.cert_hashes) WITH ORDINALITY AS u(cert_hash, ord)
			JOIN certificates cert ON cert.cert_hash = u.cert_hash
			WHERE u.ord > 1
			  AND cert.public_key_alg IN ('ECDSA-P256', 'ECDSA-P224', 'ECDSA-P192', 'Ed25519')
		),
		weak_kex_rejected AS (
			SELECT ks.domain_id
			FROM domain_kex_support ks
			JOIN toplist_ok t ON t.id = ks.domain_id
			WHERE ks.algorithm IN ('P-256', 'X25519')
			GROUP BY ks.domain_id
			HAVING COUNT(*) FILTER (WHERE ks.status = 'unsupported') = 2
		),
		static_rsa_status AS (
			SELECT cs.domain_id, cs.status
			FROM domain_cipher_support cs
			JOIN toplist_ok t ON t.id = cs.domain_id
			WHERE cs.cipher_suite = 'TLS 1.2 (Static RSA)'
		)
		SELECT
			COUNT(*) FILTER (WHERE t.kex_safe_2027),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE t.kex_safe_2027),
			COUNT(*) FILTER (WHERE t.leaf_key_safe_2027 AND NOT t.leaf_disallowed),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE t.leaf_key_safe_2027 AND NOT t.leaf_disallowed),
			COUNT(*) FILTER (WHERE t.current_chain_hash IS NOT NULL AND t.leaf_key_safe_2027 AND NOT t.leaf_disallowed AND wc.chain_hash IS NULL),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE t.current_chain_hash IS NOT NULL AND t.leaf_key_safe_2027 AND NOT t.leaf_disallowed AND wc.chain_hash IS NULL),
			COUNT(*) FILTER (WHERE t.kex_safe_2027 AND t.leaf_key_safe_2027 AND NOT t.leaf_disallowed),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE t.kex_safe_2027 AND t.leaf_key_safe_2027 AND NOT t.leaf_disallowed),
			COUNT(*) FILTER (
				WHERE t.tls_version NOT IN ('TLS 1.0', 'TLS 1.1')
				  AND NOT t.kex_disallowed
				  AND NOT t.leaf_disallowed
				  AND sr.status = 'unsupported'
			),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (
				WHERE t.tls_version NOT IN ('TLS 1.0', 'TLS 1.1')
				  AND NOT t.kex_disallowed
				  AND NOT t.leaf_disallowed
				  AND sr.status = 'unsupported'
			),
			COUNT(*) FILTER (WHERE sr.status IN ('supported', 'unsupported')),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE sr.status IN ('supported', 'unsupported')),
			COUNT(*) FILTER (WHERE wkr.domain_id IS NOT NULL),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE wkr.domain_id IS NOT NULL),
			COUNT(*) FILTER (WHERE t.leaf_disallowed OR t.kex_disallowed),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE t.leaf_disallowed OR t.kex_disallowed),
			COUNT(*) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND t.kex_safe_2027 AND t.leaf_key_safe_2027),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND t.kex_safe_2027 AND t.leaf_key_safe_2027),
			COUNT(*) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND t.kex_safe_2027 AND NOT t.leaf_key_safe_2027),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND t.kex_safe_2027 AND NOT t.leaf_key_safe_2027),
			COUNT(*) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND NOT t.kex_safe_2027 AND t.leaf_key_safe_2027),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND NOT t.kex_safe_2027 AND t.leaf_key_safe_2027),
			COUNT(*) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND NOT t.kex_safe_2027 AND NOT t.leaf_key_safe_2027),
			COUNT(DISTINCT t.current_leaf_cert_hash) FILTER (WHERE NOT t.leaf_disallowed AND NOT t.kex_disallowed AND NOT t.kex_safe_2027 AND NOT t.leaf_key_safe_2027)
		FROM toplist_ok t
		LEFT JOIN weak_chain wc ON wc.chain_hash = t.current_chain_hash
		LEFT JOIN weak_kex_rejected wkr ON wkr.domain_id = t.id
		LEFT JOIN static_rsa_status sr ON sr.domain_id = t.id
	`).Scan(
		&c.DefaultKexSafeDomains, &c.DefaultKexSafeCerts,
		&c.LeafSafeDomains, &c.LeafSafeCerts,
		&c.ChainCleanDomains, &c.ChainCleanCerts,
		&c.CombinedSafeDomains, &c.CombinedSafeCerts,
		&c.NoLegacyDomains, &c.NoLegacyCerts,
		&c.StaticRSAProbedDomains, &c.StaticRSAProbedCerts,
		&c.NoWeakFallbackDomains, &c.NoWeakFallbackCerts,
		&c.DisallowedDomains, &c.DisallowedCerts,
		&c.Safe2028Domains, &c.Safe2028Certs,
		&c.Leaf2027Domains, &c.Leaf2027Certs,
		&c.Kex2027Domains, &c.Kex2027Certs,
		&c.Both2027Domains, &c.Both2027Certs,
	)
	if err != nil {
		return nil, nil, err
	}

	criteria, exposure := buildNISTTransitionRows(c, totalDomains, totalCerts)
	return criteria, exposure, nil
}

func (r *Repository) queryCATransitionBreakdown(ctx context.Context) ([]CATransitionRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH toplist_ok AS (
			SELECT
				d.current_chain_hash,
				COALESCE(NULLIF(c.issuer_org, ''), NULLIF(c.issuer_cn, ''), 'Unknown') AS issuer_org,
				c.public_key_alg,
				c.public_key_bits,
				c.is_pq_key
			FROM domains d
			JOIN certificates c ON c.cert_hash = d.current_leaf_cert_hash
			WHERE d.is_toplist = TRUE AND d.current_status = 'ok'
		),
		active_chains AS (
			SELECT DISTINCT current_chain_hash AS chain_hash
			FROM toplist_ok
			WHERE current_chain_hash IS NOT NULL
		),
		nonleaf_weak_chain AS (
			SELECT DISTINCT ch.chain_hash
			FROM active_chains ac
			JOIN chains ch ON ch.chain_hash = ac.chain_hash
			CROSS JOIN LATERAL unnest(ch.cert_hashes) WITH ORDINALITY AS u(cert_hash, ord)
			JOIN certificates cert ON cert.cert_hash = u.cert_hash
			WHERE u.ord > 1
			  AND cert.public_key_alg IN ('ECDSA-P256', 'ECDSA-P224', 'ECDSA-P192', 'Ed25519')
		)
		SELECT
			t.issuer_org,
			COUNT(*) AS total,
			COUNT(*) FILTER (WHERE t.public_key_alg IN ('ECDSA-P256', 'ECDSA-P224', 'Ed25519')) AS p256_cnt,
			COUNT(*) FILTER (WHERE t.public_key_alg IN ('ECDSA-P384', 'ECDSA-P521', 'Ed448')) AS p384_cnt,
			COUNT(*) FILTER (WHERE t.public_key_alg LIKE 'RSA-%' AND t.public_key_bits >= 2048) AS rsa_cnt,
			COUNT(*) FILTER (WHERE t.is_pq_key = TRUE) AS pq_cnt,
			COUNT(*) FILTER (WHERE nwc.chain_hash IS NOT NULL) AS nonleaf_p256_cnt
		FROM toplist_ok t
		LEFT JOIN nonleaf_weak_chain nwc ON nwc.chain_hash = t.current_chain_hash
		GROUP BY t.issuer_org
		ORDER BY total DESC
		LIMIT 10
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CATransitionRow
	for rows.Next() {
		var row CATransitionRow
		if err := rows.Scan(
			&row.IssuerOrg,
			&row.DomainCount,
			&row.P256Count,
			&row.P384Count,
			&row.RSACount,
			&row.PQCount,
			&row.NonLeafP256Count,
		); err != nil {
			return nil, err
		}
		if row.DomainCount > 0 {
			d := float64(row.DomainCount)
			row.P256Pct = float64(row.P256Count) * 100.0 / d
			row.P384Pct = float64(row.P384Count) * 100.0 / d
			row.RSAPct = float64(row.RSACount) * 100.0 / d
			row.PQPct = float64(row.PQCount) * 100.0 / d
			row.NonLeafP256Pct = float64(row.NonLeafP256Count) * 100.0 / d
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ComputeDomainTransitionSummary derives a visitor-facing USG / NIST Dec 30, 2026
// cryptographic transition assessment from a reachable DomainDetail without
// additional database queries.
func ComputeDomainTransitionSummary(d *DomainDetail) *DomainTransitionSummary {
	if d == nil || d.CurrentStatus != scanner.StatusOK {
		return nil
	}

	s := &DomainTransitionSummary{}

	// 1. Default Key Exchange assessment
	s.DefaultKexStatus = scanner.ClassifyKexNISTStatus(d.KeyExchange, d.KexPQClass)
	switch s.DefaultKexStatus {
	case scanner.NISTStatusPQApproved:
		if d.KexPQClass == scanner.PQClassPurePQ {
			s.DefaultKexNote = fmt.Sprintf("Negotiates approved pure post-quantum key exchange (%s).", d.KeyExchange)
		} else {
			s.DefaultKexNote = fmt.Sprintf("Negotiates approved hybrid post-quantum key exchange (%s); NIST permits classical curves inside ML-KEM hybrids past 2027.", d.KeyExchange)
		}
	case scanner.NISTStatusInterim2028:
		s.DefaultKexNote = fmt.Sprintf("Negotiates interim classical group %s (acceptable through Dec 31, 2028; deprecated 2029–2032; disallowed Jan 1, 2033).", d.KeyExchange)
	case scanner.NISTStatusDeprecated2027:
		s.DefaultKexNote = fmt.Sprintf("Negotiates standalone %s (<384-bit ECC), deprecated Dec 30, 2026 and disallowed after Dec 31, 2027.", d.KeyExchange)
	case scanner.NISTStatusDisallowed:
		s.DefaultKexNote = fmt.Sprintf("Negotiates disallowed legacy key exchange (%s); immediate mitigation recommended.", d.KeyExchange)
	default:
		s.DefaultKexNote = fmt.Sprintf("Negotiated key exchange: %s.", d.KeyExchange)
	}

	// 2. Classical KEX fallback & interim bridge readiness
	var weakSupported []string
	var weakUnsupported int
	var interimSupported []string
	for _, ks := range d.ClassicalKexSupport {
		switch ks.Algorithm {
		case "X25519", "P-256":
			if ks.Status == scanner.ProbeStatusSupported && ks.Supported {
				weakSupported = append(weakSupported, ks.Algorithm)
			} else if ks.Status == scanner.ProbeStatusUnsupported {
				weakUnsupported++
			}
		case "P-384", "P-521":
			if ks.Status == scanner.ProbeStatusSupported && ks.Supported {
				interimSupported = append(interimSupported, ks.Algorithm)
			}
		}
	}
	switch {
	case len(weakSupported) > 0:
		s.KexFallbackStatus = scanner.NISTStatusDeprecated2027
		note := fmt.Sprintf("Still accepts standalone %s fallback (disallowed after Dec 31, 2027).", strings.Join(weakSupported, " and "))
		if !d.HasPQKex && len(interimSupported) > 0 {
			note += fmt.Sprintf(" Also supports %s, allowing a configuration-only interim bridge.", strings.Join(interimSupported, " / "))
		}
		s.KexFallbackNote = note
	case weakUnsupported == 2:
		s.KexFallbackStatus = scanner.NISTStatusPQApproved
		s.KexFallbackNote = "Rejects standalone X25519 and P-256 key exchange fallbacks."
	default:
		s.KexFallbackStatus = scanner.NISTStatusUnknown
		s.KexFallbackNote = "Standalone <384-bit ECC fallback status not yet fully determined."
	}

	// 3. Leaf Certificate assessment
	leafIsPQKey := strings.HasPrefix(strings.ToUpper(d.LeafKeyAlg), "ML-DSA") || strings.HasPrefix(strings.ToUpper(d.LeafKeyAlg), "SLH-DSA")
	leafIsPQSig := strings.HasPrefix(strings.ToUpper(d.LeafSigAlg), "ML-DSA") || strings.HasPrefix(strings.ToUpper(d.LeafSigAlg), "SLH-DSA")
	s.LeafCertStatus = scanner.ClassifyCertNISTStatus(d.LeafKeyAlg, d.LeafKeyBits, leafIsPQKey, d.LeafSigAlg, leafIsPQSig)
	switch s.LeafCertStatus {
	case scanner.NISTStatusPQApproved:
		s.LeafCertNote = fmt.Sprintf("Uses NIST-approved post-quantum leaf certificate (%s / %s).", d.LeafKeyAlg, d.LeafSigAlg)
	case scanner.NISTStatusInterim2028:
		s.LeafCertNote = fmt.Sprintf("Uses interim-acceptable %s leaf key (%s), acceptable through Dec 31, 2028 (disallowed Jan 1, 2033).", d.LeafKeyAlg, d.LeafSigAlg)
	case scanner.NISTStatusDeprecated2027:
		s.LeafCertNote = fmt.Sprintf("Uses %s leaf key (<384-bit ECC), deprecated Dec 30, 2026 and disallowed after Dec 31, 2027; migrate to PQ or interim ECDSA-P384 / RSA ≥ 2048.", d.LeafKeyAlg)
	case scanner.NISTStatusDisallowed:
		s.LeafCertNote = fmt.Sprintf("Uses disallowed leaf cryptography (%s / %s); immediate replacement recommended.", d.LeafKeyAlg, d.LeafSigAlg)
	default:
		s.LeafCertNote = fmt.Sprintf("Leaf certificate: %s (%s).", d.LeafKeyAlg, d.LeafSigAlg)
	}

	// 4. Intermediate / Presented Chain assessment (non-leaf <384-bit ECC)
	var weakIntermediates []string
	for _, cert := range d.Certificates {
		if cert.Position == 0 {
			continue
		}
		if scanner.ClassifyCertKeyNISTStatus(cert.PublicKeyAlg, cert.PublicKeyBits, cert.IsPQKey) == scanner.NISTStatusDeprecated2027 {
			label := cert.SubjectCN
			if label == "" {
				label = cert.IssuerOrg
			}
			if label == "" {
				label = fmt.Sprintf("cert #%d", cert.Position)
			}
			weakIntermediates = append(weakIntermediates, fmt.Sprintf("%s (%s)", label, cert.PublicKeyAlg))
		}
	}
	switch {
	case len(weakIntermediates) > 0:
		s.ChainStatus = scanner.NISTStatusDeprecated2027
		s.ChainNote = fmt.Sprintf("Presented chain includes <384-bit ECC intermediate: %s.", strings.Join(weakIntermediates, ", "))
	case len(d.Certificates) > 1:
		if s.LeafCertStatus == scanner.NISTStatusDeprecated2027 || s.LeafCertStatus == scanner.NISTStatusDisallowed {
			s.ChainStatus = scanner.NISTStatusInterim2028
			s.ChainNote = "Non-leaf intermediate certificates use ≥384-bit ECC or RSA ≥ 2048 (only the leaf certificate needs key migration)."
		} else {
			s.ChainStatus = scanner.NISTStatusInterim2028
			if s.LeafCertStatus == scanner.NISTStatusPQApproved && d.ChainSigPQClass == scanner.PQClassPurePQ {
				s.ChainStatus = scanner.NISTStatusPQApproved
				s.ChainNote = "Full presented certificate chain uses post-quantum cryptography."
			} else {
				s.ChainNote = "Full presented certificate chain is free of <384-bit elliptic curves."
			}
		}
	default:
		s.ChainStatus = s.LeafCertStatus
		s.ChainNote = "Single certificate presented."
	}

	// 5. Legacy Transport (TLS 1.0/1.1 & TLS 1.2 Static RSA)
	staticRSASupported := false
	staticRSAUnsupported := false
	for _, cs := range d.CipherSupport {
		if cs.CipherSuite == "TLS 1.2 (Static RSA)" {
			if cs.Status == scanner.ProbeStatusSupported && cs.Supported {
				staticRSASupported = true
			} else if cs.Status == scanner.ProbeStatusUnsupported {
				staticRSAUnsupported = true
			}
		}
	}
	switch {
	case d.TLSVersion == "TLS 1.0" || d.TLSVersion == "TLS 1.1":
		s.LegacyTransportStatus = scanner.NISTStatusDisallowed
		s.LegacyTransportNote = fmt.Sprintf("Negotiates deprecated legacy protocol %s; upgrade to TLS 1.3.", d.TLSVersion)
	case staticRSASupported:
		s.LegacyTransportStatus = scanner.NISTStatusDisallowed
		s.LegacyTransportNote = "Accepts TLS 1.2 Static RSA key transport (disallowed under NIST SP 800-56B / SP 800-131A); disable static RSA suites."
	case staticRSAUnsupported:
		s.LegacyTransportStatus = scanner.NISTStatusPQApproved
		s.LegacyTransportNote = "Does not accept TLS 1.2 Static RSA key transport or TLS 1.0/1.1."
	default:
		s.LegacyTransportStatus = scanner.NISTStatusUnknown
		s.LegacyTransportNote = "Legacy TLS 1.2 Static RSA support not yet determined."
	}

	// 6. Overall Posture Headline
	switch {
	case s.DefaultKexStatus == scanner.NISTStatusDisallowed ||
		s.LeafCertStatus == scanner.NISTStatusDisallowed ||
		s.LegacyTransportStatus == scanner.NISTStatusDisallowed:
		s.OverallStatus = scanner.NISTStatusDisallowed
		s.OverallLabel = "Immediate Mitigation Needed"
	case s.DefaultKexStatus == scanner.NISTStatusDeprecated2027 && s.LeafCertStatus == scanner.NISTStatusDeprecated2027:
		s.OverallStatus = scanner.NISTStatusDeprecated2027
		s.OverallLabel = "2027 KEX & Certificate Exposure"
	case s.LeafCertStatus == scanner.NISTStatusDeprecated2027 || s.ChainStatus == scanner.NISTStatusDeprecated2027:
		s.OverallStatus = scanner.NISTStatusDeprecated2027
		s.OverallLabel = "2027 Certificate Exposure"
	case s.DefaultKexStatus == scanner.NISTStatusDeprecated2027:
		s.OverallStatus = scanner.NISTStatusDeprecated2027
		s.OverallLabel = "2027 Key Exchange Exposure"
	case s.DefaultKexStatus == scanner.NISTStatusPQApproved && s.KexFallbackStatus == scanner.NISTStatusPQApproved:
		s.OverallStatus = scanner.NISTStatusPQApproved
		s.OverallLabel = "Post-2027 Ready"
	default:
		s.OverallStatus = scanner.NISTStatusInterim2028
		s.OverallLabel = "Interim Safe Through 2028"
	}

	return s
}
