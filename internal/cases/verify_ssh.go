package cases

import (
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func sshEvidenceRef(obs FreshEvidenceObservation, directive, observedValue string) models.EvidenceRef {
	files := append([]string(nil), obs.Facts.SSH.ConfigFiles...)
	sort.Strings(files)
	return makeEvidenceRef("ssh_directive", "ssh", directive,
		directive, observedValue, strings.Join(files, "\x00"),
		strconv.FormatBool(obs.Facts.SSH.Present))
}

func sshComplianceRef(obs FreshEvidenceObservation) models.EvidenceRef {
	algorithms := []string(nil)
	pqc := false
	if obs.Facts.Compliance != nil {
		algorithms = append(algorithms, obs.Facts.Compliance.SSHKexAlgorithms...)
		pqc = obs.Facts.Compliance.SSHPQCKex
	}
	sort.Strings(algorithms)
	material := append([]string{"ssh_pqc_kex", strings.Join(algorithms, "\x00")}, strconv.FormatBool(pqc))
	return makeEvidenceRef("ssh_pqc_kex", "compliance", canonicalConfigID(""), material...)
}

func evaluateSSHPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation) models.VerificationResult {
	obs := observation
	if pred.SSH == nil || strings.TrimSpace(pred.SSH.Directive) == "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_ssh_predicate"}
	}
	collector := obs.Collectors["ssh"]
	ssh := obs.Facts.SSH
	if collector.SSHUnresolvedMatch || collector.SSHIncludesReadable == nil || !*collector.SSHIncludesReadable ||
		ssh.HasMatchBlocks || len(ssh.UnreadableIncludes) > 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_config_ambiguous"}
	}
	if !collector.SSHEffectiveObserved || !ssh.Present || !ssh.EffectiveObserved {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}
	}
	directive := canonicalText(pred.SSH.Directive)
	switch directive {
	case "permit_root_login":
		value := canonicalText(ssh.PermitRootLogin)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		expected := canonicalText(pred.SSH.Expected)
		allowed := false
		switch expected {
		case "", "no":
			allowed = value == "no"
		case "no|prohibit-password", "prohibit-password|no":
			allowed = value == "no" || value == "prohibit-password"
		default:
			allowed = value == expected
		}
		if allowed {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "password_authentication":
		value := canonicalText(ssh.PasswordAuthentication)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "permit_empty_passwords":
		value := canonicalText(ssh.PermitEmptyPasswords)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "x11_forwarding":
		value := canonicalText(ssh.X11Forwarding)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "max_auth_tries":
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, strconv.Itoa(ssh.MaxAuthTries))}
		if ssh.MaxAuthTries <= 0 {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if ssh.MaxAuthTries <= 4 {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "ssh_pqc_kex":
		refs := []models.EvidenceRef{sshComplianceRef(obs), sshEvidenceRef(obs, directive, strconv.FormatBool(obs.Facts.Compliance != nil && obs.Facts.Compliance.SSHPQCKex))}
		if obs.Facts.Compliance == nil {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if obs.Facts.Compliance.SSHPQCKex {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	default:
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_ssh_directive"}
	}
}
