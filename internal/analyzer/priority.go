package analyzer

import (
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const PriorityScoreVersion = "v1"

type AssetCriticality struct {
	Tier  string
	Delta int
	Key   string
	Value string
}

type priorityTagMatch struct {
	crit    AssetCriticality
	normKey string
	rawKey  string
}

func ResolveAssetCriticality(host models.Host) AssetCriticality {
	tags := host.ServerOriginTags()
	if len(tags) == 0 {
		return AssetCriticality{}
	}
	rawKeys := make([]string, 0, len(tags))
	for rawKey := range tags {
		rawKeys = append(rawKeys, rawKey)
	}
	sort.Strings(rawKeys)

	primary := make([]priorityTagMatch, 0)
	secondary := make([]priorityTagMatch, 0)
	for _, rawKey := range rawKeys {
		value := tags[rawKey]
		normKey := strings.ToLower(strings.TrimSpace(rawKey))
		normVal := strings.ToLower(strings.TrimSpace(value))
		if normVal == "" {
			continue
		}
		if tier, delta, ok := primaryCriticality(normKey, normVal); ok {
			primary = append(primary, priorityTagMatch{
				crit:    AssetCriticality{Tier: tier, Delta: delta, Key: normKey, Value: normVal},
				normKey: normKey,
				rawKey:  rawKey,
			})
			continue
		}
		if tier, delta, ok := secondaryCriticality(normKey, normVal); ok {
			secondary = append(secondary, priorityTagMatch{
				crit:    AssetCriticality{Tier: tier, Delta: delta, Key: normKey, Value: normVal},
				normKey: normKey,
				rawKey:  rawKey,
			})
		}
	}

	matches := primary
	if len(matches) == 0 {
		matches = secondary
	}
	if len(matches) == 0 {
		return AssetCriticality{}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].crit.Delta != matches[j].crit.Delta {
			return matches[i].crit.Delta > matches[j].crit.Delta
		}
		if matches[i].normKey != matches[j].normKey {
			return matches[i].normKey < matches[j].normKey
		}
		return matches[i].rawKey < matches[j].rawKey
	})
	return matches[0].crit
}

func primaryCriticality(normKey, normVal string) (string, int, bool) {
	switch normKey {
	case "criticality", "asset_criticality", "tier", "asset_tier", "importance":
	default:
		return "", 0, false
	}
	switch normVal {
	case "critical", "tier0", "tier-0", "t0", "p0", "crown-jewel", "crown_jewel", "mission-critical", "mission_critical":
		return "critical", 15, true
	case "high", "tier1", "tier-1", "t1", "p1":
		return "high", 8, true
	case "medium", "standard", "tier2", "tier-2", "t2", "p2":
		return "medium", 0, true
	case "low", "tier3", "tier-3", "t3", "p3":
		return "low", -8, true
	default:
		return "", 0, false
	}
}

func secondaryCriticality(normKey, normVal string) (string, int, bool) {
	switch normKey {
	case "env", "environment":
	default:
		return "", 0, false
	}
	switch normVal {
	case "prod", "production":
		return "high", 8, true
	case "staging", "stage", "preprod", "pre-prod", "uat":
		return "medium", 0, true
	case "dev", "development", "test", "testing", "sandbox", "qa":
		return "low", -8, true
	default:
		return "", 0, false
	}
}

func clampInt(value, lo, hi int) int {
	if value < lo {
		return lo
	}
	if value > hi {
		return hi
	}
	return value
}

func ComputeAttackPathPriority(baseScore int, host models.Host) (int, string, AssetCriticality) {
	crit := ResolveAssetCriticality(host)
	if baseScore <= 0 {
		return 0, PriorityScoreVersion, crit
	}
	return clampInt(baseScore+crit.Delta, 1, 100), PriorityScoreVersion, crit
}

func ComputeTriageHostPriority(verdict models.TriageVerdict, advisory *models.TriageAdvisory, host models.Host) (int, string, AssetCriticality) {
	crit := ResolveAssetCriticality(host)
	if verdict == models.VerdictNotAffected || verdict == models.VerdictUnknown {
		return 0, PriorityScoreVersion, crit
	}
	base := 0
	switch verdict {
	case models.VerdictExploitableNow:
		base = 55
	case models.VerdictInternalOnly:
		base = 35
	case models.VerdictPresentMitigated:
		base = 15
	}
	if advisory != nil {
		switch strings.ToLower(strings.TrimSpace(string(advisory.Severity))) {
		case "critical":
			base += 20
		case "high":
			base += 12
		case "medium":
			base += 6
		case "low":
			base += 2
		}
		if advisory.KEV {
			base += 15
		}
		if advisory.EPSSScore >= 0.20 {
			base += 10
		} else if advisory.EPSSScore >= 0.10 {
			base += 5
		}
	}
	base = clampInt(base, 1, 100)
	base = clampInt(base+crit.Delta, 1, 100)
	return base, PriorityScoreVersion, crit
}
