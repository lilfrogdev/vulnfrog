package compliance

import (
	"math"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// BuildCryptoPosture aggregates the canonical fleet CBOM and PQC readiness view.
func BuildCryptoPosture(hosts []models.Host, snapshots map[string]*models.Snapshot, hostFilter string) models.CryptoPostureResponse {
	resp := models.CryptoPostureResponse{
		TLSVersionCounts: map[string]int{},
		Hosts:            []models.HostCryptoSummary{},
		Endpoints:        []models.CryptoEndpointSummary{},
	}

	filter := strings.TrimSpace(hostFilter)
	included := make([]models.Host, 0, len(hosts))
	for _, host := range hosts {
		if filter != "" && host.ID != filter && !strings.EqualFold(host.Hostname, filter) {
			continue
		}
		included = append(included, host)
	}
	sort.Slice(included, func(i, j int) bool {
		left, right := strings.ToLower(included[i].Hostname), strings.ToLower(included[j].Hostname)
		if left != right {
			return left < right
		}
		return included[i].ID < included[j].ID
	})

	for _, host := range included {
		summary := models.HostCryptoSummary{
			HostID:     host.ID,
			Hostname:   host.Hostname,
			HostStatus: host.Status,
		}

		snap := snapshots[host.ID]
		if snap != nil {
			if c := snap.Facts.Compliance; c != nil {
				summary.FIPSEnabled = c.FIPSEnabled
				summary.CryptoPolicy = c.CryptoPolicy
				summary.SSHKexAlgorithms = append([]string(nil), c.SSHKexAlgorithms...)
				summary.SSHPQCKex = c.SSHPQCKex
				if len(c.SSHKexAlgorithms) > 0 || c.SSHPQCKex {
					resp.SSHTotalHosts++
					if c.SSHPQCKex {
						resp.SSHPQCHosts++
					}
				}
			}

			for _, cert := range snap.Facts.TLSCerts {
				if cert.Error != "" {
					continue
				}
				legacy := isLegacyTLS(cert.TLSVersion)
				weak := isWeakKey(cert)
				if legacy {
					summary.TLSLegacyCount++
					resp.TLSLegacyCount++
				}
				if weak {
					summary.WeakCertCount++
					resp.WeakCertCount++
				}
				if cert.TLSVersion != "" {
					resp.TLSVersionCounts[cert.TLSVersion]++
				}

				live := isLiveTLSEndpoint(cert)
				if live {
					summary.TLSEndpoints++
					resp.TLSEndpointsTotal++
					if cert.PQCKeyExchange {
						summary.TLSPQCEnabled++
						resp.TLSPQCEnabled++
					}
				}

				resp.Endpoints = append(resp.Endpoints, models.CryptoEndpointSummary{
					HostID:         host.ID,
					Hostname:       host.Hostname,
					Source:         cert.Source,
					Target:         cert.Target,
					Subject:        cert.Subject,
					TLSVersion:     cert.TLSVersion,
					CipherSuite:    cert.CipherSuite,
					KeyExchange:    cert.KeyExchange,
					PQCKeyExchange: cert.PQCKeyExchange,
					PublicKeyAlgo:  cert.PublicKeyAlgo,
					PublicKeyBits:  cert.PublicKeyBits,
					SignatureAlgo:  cert.SignatureAlgo,
					LegacyTLS:      legacy,
					WeakKey:        weak,
					DaysRemaining:  cert.DaysRemaining,
					Expired:        cert.Expired,
				})
			}
		}

		resp.Hosts = append(resp.Hosts, summary)
	}

	denominator := resp.TLSEndpointsTotal + resp.SSHTotalHosts
	if denominator > 0 {
		numerator := resp.TLSPQCEnabled + resp.SSHPQCHosts
		resp.PQCReadinessPct = math.Round((float64(numerator)/float64(denominator))*100*10) / 10
	}

	sort.Slice(resp.Endpoints, func(i, j int) bool {
		left, right := resp.Endpoints[i], resp.Endpoints[j]
		leftHost, rightHost := strings.ToLower(left.Hostname), strings.ToLower(right.Hostname)
		if leftHost != rightHost {
			return leftHost < rightHost
		}
		if left.Target != right.Target {
			return left.Target < right.Target
		}
		return left.Source < right.Source
	})

	return resp
}

func isLiveTLSEndpoint(cert models.TLSCertInfo) bool {
	return cert.Source == "probe" || cert.TLSVersion != "" || cert.KeyExchange != "" || cert.PQCKeyExchange
}

func isLegacyTLS(version string) bool {
	return analyzer.IsLegacyTLSVersion(version)
}

func isWeakKey(cert models.TLSCertInfo) bool {
	return analyzer.WeakKeyReason(cert) != ""
}
