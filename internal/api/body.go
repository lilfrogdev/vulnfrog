package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var gzipReaders sync.Pool

var ErrBodyTooLarge = errors.New("request body too large")

// readMaybeGzipRaw bounds compressed and decompressed payloads, preserving gzip-bomb safety.
func readMaybeGzipRaw(w http.ResponseWriter, r *http.Request, maxCompressed, maxDecompressed int64) ([]byte, error) {
	body := http.MaxBytesReader(w, r.Body, maxCompressed)
	compressed, err := io.ReadAll(io.LimitReader(body, maxCompressed+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, ErrBodyTooLarge
		}
		return nil, err
	}
	if int64(len(compressed)) > maxCompressed {
		return nil, ErrBodyTooLarge
	}

	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		if int64(len(compressed)) > maxDecompressed {
			return nil, ErrBodyTooLarge
		}
		return compressed, nil
	}
	src := bytes.NewReader(compressed)
	gz, _ := gzipReaders.Get().(*gzip.Reader)
	if gz == nil {
		gz, err = gzip.NewReader(src)
	} else {
		err = gz.Reset(src)
	}
	if err != nil {
		return nil, err
	}
	defer func() { gz.Close(); src.Reset(nil); gzipReaders.Put(gz) }()
	raw, err := io.ReadAll(io.LimitReader(gz, maxDecompressed+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxDecompressed {
		return nil, ErrBodyTooLarge
	}
	return raw, nil
}

func readMaybeGzipJSON(w http.ResponseWriter, r *http.Request, dst any, maxCompressed, maxDecompressed int64) error {
	raw, err := readMaybeGzipRaw(w, r, maxCompressed, maxDecompressed)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

// requestScheme only accepts http/https from X-Forwarded-Proto on trusted proxy peers.
func (s *Server) requestScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if netutil.IsTrustedProxy(r, s.trustedProxies) {
		if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
			scheme := strings.ToLower(proto)
			if scheme == "http" || scheme == "https" {
				return scheme
			}
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (s *Server) isSecureCookieRequest(r *http.Request) bool {
	if s.auth != nil && s.auth.CookieSecure() {
		return true
	}
	if strings.HasPrefix(s.configuredBaseURL(), "https://") {
		return true
	}
	return s.requestScheme(r) == "https"
}

func (s *Server) afterFindingsPersisted(ctx context.Context, workspaceID string, host *models.Host, findings []models.Finding, policy *models.Policy, r *http.Request, recalcHost bool) {
	s.afterFindingsPersistedWithBaseURL(ctx, workspaceID, host, findings, policy, s.configuredBaseURL(), recalcHost)
}
func (s *Server) afterFindingsPersistedWithBaseURL(ctx context.Context, workspaceID string, host *models.Host, findings []models.Finding, policy *models.Policy, _ string, recalcHost bool) {
	if host == nil {
		return
	}
	if recalcHost {
		if err := s.recalculateHost(ctx, workspaceID, host.ID); err != nil {
			log.Printf("api: recalculate host posture: %v", err)
		}
	}
	now := time.Now().UTC()
	s.recordFleetPostureDebounced(ctx, workspaceID, now)
	if policy == nil {
		loaded, err := s.loadWorkspacePolicy(ctx, workspaceID)
		if err != nil {
			log.Printf("api: load workspace policy: %v", err)
		} else {
			policy = loaded
		}
	}
	if s.cases != nil {
		if _, err := s.cases.ReconcileHost(ctx, workspaceID, host.ID, nil); err != nil {
			log.Printf("api: reconcile cases for host %s: %v", host.ID, err)
			s.wakeDeliveryOutboxWorkers()
			return
		}
	}
	remaining := findings
	if s.cases != nil && len(findings) > 0 {
		skip := func(f models.Finding) bool {
			return evidenceBool(f.Evidence, "kev_promoted") || evidenceBool(f.Evidence, "epss_spike")
		}
		resolved := store.ResolveActiveCaseFindingGroups(ctx, s.store, workspaceID, findings, skip)
		if len(resolved.Failed) == 0 {
			remaining = resolved.Unassociated
		} else {
			associated := make(map[string]struct{}, len(findings))
			for _, g := range resolved.Groups {
				for _, f := range g.Findings {
					associated[f.ID] = struct{}{}
				}
			}
			remaining = make([]models.Finding, 0, len(resolved.Unassociated)+len(resolved.Failed))
			for _, f := range findings {
				if !skip(f) {
					if _, ok := associated[f.ID]; ok {
						continue
					}
				}
				remaining = append(remaining, f)
			}
		}
	}
	configured := s.configuredBaseURL()
	if len(remaining) > 0 {
		if s.alerts != nil && policy != nil {
			alertCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			s.alerts.DispatchFindings(alertCtx, workspaceID, *host, remaining, *policy, configured)
			cancel()
		}
		if s.cases == nil {
			s.dispatchWakeupsAsync(workspaceID, *host, remaining, configured)
		}
	}
	s.wakeDeliveryOutboxWorkers()
}
