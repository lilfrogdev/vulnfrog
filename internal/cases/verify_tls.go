package cases

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseTLSVersionRank(version string) (int, bool) {
	value := strings.ToUpper(strings.TrimSpace(version))
	if value == "" {
		return 0, false
	}
	value = strings.ReplaceAll(value, "_", ".")
	value = strings.ReplaceAll(value, " ", "")
	value = strings.TrimPrefix(value, "TLS")
	value = strings.TrimPrefix(value, "V")
	value = strings.TrimPrefix(value, ".")
	switch value {
	case "1.0":
		return 10, true
	case "1.1":
		return 11, true
	case "1.2":
		return 12, true
	case "1.3":
		return 13, true
	}
	return 0, false
}

func tlsTrustValidated(trusted map[string]bool, endpoints ...string) bool {
	if len(trusted) == 0 {
		return false
	}
	matched := false
	for _, endpoint := range endpoints {
		if endpoint == "" {
			continue
		}
		canonical := canonicalEndpoint(endpoint)
		if canonical == "" {
			continue
		}
		for key, ok := range trusted {
			if key != endpoint && key != canonical && canonicalEndpoint(key) != canonical {
				continue
			}
			if !ok {
				return false
			}
			matched = true
		}
	}
	return matched
}

func tlsCertEvidenceRefs(obs FreshEvidenceObservation, matches []models.TLSCertInfo) []models.EvidenceRef {
	collector := obs.Collectors["tls"]
	refs := make([]models.EvidenceRef, 0, len(matches))
	for _, cert := range matches {
		trusted := tlsTrustValidated(collector.TLSTrustValidated, cert.Target)
		sans := append([]string(nil), cert.SANs...)
		sort.Strings(sans)
		refs = append(refs, makeEvidenceRef("tls_cert", "tls", canonicalText(cert.Source)+"|"+canonicalEndpoint(cert.Target),
			canonicalText(cert.Source), canonicalEndpoint(cert.Target), cert.Subject, cert.Issuer, strings.Join(sans, "\x00"),
			cert.TLSVersion, cert.CipherSuite, cert.KeyExchange, strconv.FormatBool(cert.PQCKeyExchange),
			strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo)), strconv.Itoa(cert.PublicKeyBits),
			strings.ToUpper(strings.TrimSpace(cert.SignatureAlgo)),
			cert.NotBefore.UTC().Format(time.RFC3339Nano), cert.NotAfter.UTC().Format(time.RFC3339Nano),
			strconv.FormatBool(cert.SelfSigned), strconv.FormatBool(cert.Expired), strconv.Itoa(cert.DaysRemaining),
			strconv.FormatBool(trusted), cert.Error))
	}
	return refs
}

func evaluateTLSPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation, now time.Time) models.VerificationResult {
	obs := observation
	if pred.TLS == nil {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_tls_predicate"}
	}
	spec := pred.TLS
	source := canonicalText(spec.Source)
	endpoint := canonicalEndpoint(spec.Endpoint)
	if source == "" && endpoint == "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_observation_missing_or_failed"}
	}
	matches := make([]models.TLSCertInfo, 0)
	for _, cert := range obs.Facts.TLSCerts {
		if endpoint != "" && canonicalEndpoint(cert.Target) != endpoint {
			continue
		}
		if source != "" && canonicalText(cert.Source) != source {
			continue
		}
		matches = append(matches, cert)
	}
	if len(matches) == 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_observation_missing_or_failed"}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Source != matches[j].Source {
			return matches[i].Source < matches[j].Source
		}
		if matches[i].Target != matches[j].Target {
			return matches[i].Target < matches[j].Target
		}
		return matches[i].Subject < matches[j].Subject
	})
	refs := tlsCertEvidenceRefs(obs, matches)
	for _, cert := range matches {
		if strings.TrimSpace(cert.Error) != "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_collector_error"}, refs)
		}
	}
	hasExplicitTrust := false
	for _, cert := range matches {
		if cert.TrustVerified != nil || strings.TrimSpace(cert.TrustError) != "" {
			hasExplicitTrust = true
			break
		}
	}
	firstFailed, firstUnknown := "", ""
	for _, cert := range matches {
		result := evaluateTLSCert(spec, cert, obs.Collectors["tls"], now)
		if spec.RequireValid && hasExplicitTrust && cert.TrustVerified == nil && result.Status == models.VerificationStatusPassed {
			result = models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_trust_unvalidated"}
		}
		if result.Status == models.VerificationStatusFailed && firstFailed == "" {
			firstFailed = result.ReasonCode
		}
		if result.Status == models.VerificationStatusUnknown && firstUnknown == "" {
			firstUnknown = result.ReasonCode
		}
	}
	if firstFailed != "" {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: firstFailed}, refs)
	}
	if firstUnknown != "" {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: firstUnknown}, refs)
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}

func evaluateTLSCert(spec *models.TLSPredicateSpec, cert models.TLSCertInfo, collector CollectorObservation, obsTime time.Time) models.VerificationResult {
	if strings.TrimSpace(cert.Error) != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_collector_error"}
	}
	failedReason, unknownReason := "", ""
	setFailed := func(reason string) {
		if failedReason == "" {
			failedReason = reason
		}
	}
	setUnknown := func(reason string) {
		if unknownReason == "" {
			unknownReason = reason
		}
	}
	if !cert.NotBefore.IsZero() {
		if !cert.NotAfter.IsZero() && cert.NotBefore.After(cert.NotAfter) {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_cert_interval"}
		}
		if obsTime.Before(cert.NotBefore) {
			setFailed("cert_not_yet_valid")
		}
	}
	if (spec.RequireValid || spec.MinDaysValid > 0) && cert.NotAfter.IsZero() {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "missing_cert_not_after"}
	}
	if spec.RequireMinTLS != "" {
		requiredRank, ok := parseTLSVersionRank(spec.RequireMinTLS)
		if !ok {
			setUnknown("invalid_tls_predicate")
		} else {
			observedRank, observedOK := parseTLSVersionRank(cert.TLSVersion)
			if !observedOK {
				setUnknown("tls_observation_missing_or_failed")
			} else if observedRank < requiredRank {
				setFailed("tls_protocol_below_minimum")
			}
		}
	}
	if spec.RequireNoWeak {
		if strings.TrimSpace(cert.PublicKeyAlgo) == "" || strings.TrimSpace(cert.SignatureAlgo) == "" {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_key_metadata_missing"}
		}
		algo := strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo))
		bits := cert.PublicKeyBits
		switch {
		case algo == "":
			setUnknown("tls_key_observation_missing")
		case strings.Contains(algo, "RSA"):
			if bits <= 0 {
				setUnknown("tls_key_observation_missing")
			} else if bits < 2048 {
				setFailed("tls_weak_key")
			}
		case strings.Contains(algo, "ECDSA"):
			if bits <= 0 {
				setUnknown("tls_key_observation_missing")
			} else if bits < 256 {
				setFailed("tls_weak_key")
			}
		case strings.Contains(algo, "ED25519"):
			// Ed25519 is fixed at a strong security level.
		default:
			setUnknown("tls_key_observation_missing")
		}
		signature := strings.ToUpper(strings.TrimSpace(cert.SignatureAlgo))
		for _, weak := range []string{"SHA1", "MD5", "MD2"} {
			if strings.Contains(signature, weak) {
				setFailed("tls_weak_signature")
			}
		}
	}
	if spec.RequirePQCKex {
		liveProbe := canonicalText(cert.Source) == "probe" && strings.TrimSpace(cert.KeyExchange) != ""
		if !liveProbe {
			setUnknown("tls_pqc_kex_unobserved")
		} else if !cert.PQCKeyExchange || !isPQCKeyExchangeGroup(cert.KeyExchange) {
			setFailed("tls_pqc_kex_absent")
		}
	}
	if spec.RequireValid || spec.MinDaysValid > 0 {
		if cert.Expired {
			setFailed("tls_certificate_expired")
		}
		if !cert.NotAfter.IsZero() && !cert.NotAfter.After(obsTime) {
			setFailed("tls_certificate_expired")
		}
	}
	if spec.RequireValid {
		if cert.SelfSigned {
			setFailed("tls_certificate_self_signed")
		}
		if collector.TLSTrustComplete != nil && !*collector.TLSTrustComplete {
			setUnknown("tls_trust_incomplete")
		}
		if strings.TrimSpace(cert.TrustError) != "" || (cert.TrustVerified != nil && !*cert.TrustVerified) {
			setUnknown("tls_trust_unvalidated")
		}
		trusted := tlsTrustValidated(collector.TLSTrustValidated, spec.Endpoint, cert.Target)
		if !trusted {
			setUnknown("tls_trust_unvalidated")
		}
	}
	if spec.MinDaysValid > 0 && !cert.NotAfter.IsZero() {
		remaining := cert.NotAfter.Sub(obsTime)
		if remaining < 0 {
			setFailed("tls_certificate_expired")
		} else if days := int(math.Floor(remaining.Hours() / 24)); days <= spec.MinDaysValid {
			setFailed("tls_certificate_expiring")
		}
		if cert.DaysRemaining < 0 {
			setFailed("tls_certificate_expired")
		} else if cert.DaysRemaining > 0 && cert.DaysRemaining <= spec.MinDaysValid {
			setFailed("tls_certificate_expiring")
		}
	}
	if failedReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: failedReason}
	}
	if unknownReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: unknownReason}
	}
	return models.VerificationResult{Status: models.VerificationStatusPassed}
}

func isPQCKeyExchangeGroup(group string) bool {
	lower := strings.ToLower(strings.TrimSpace(group))
	for _, marker := range []string{"mlkem", "kyber", "sntrup", "frodokem"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
