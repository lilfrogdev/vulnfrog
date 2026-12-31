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
)

var gzipReaders sync.Pool

var ErrBodyTooLarge = errors.New("request body too large")

type optionalField[T any] struct {
	Set, Null bool
	Value     T
}

func (o *optionalField[T]) UnmarshalJSON(data []byte) error {
	o.Set, o.Null = true, string(bytes.TrimSpace(data)) == "null"
	if o.Null {
		return nil
	}
	return json.Unmarshal(data, &o.Value)
}

type routeOptionsPatch struct {
	HostTags       optionalField[map[string]string]        `json:"host_tags"`
	Categories     optionalField[[]models.FindingCategory] `json:"categories"`
	TimeoutSeconds optionalField[int]                      `json:"timeout_seconds"`
	PayloadMode    optionalField[string]                   `json:"payload_mode"`
}

func setIfSet[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

func setIfNonZero[T comparable](dst *T, v T) {
	var zero T
	if v != zero {
		*dst = v
	}
}

func (p routeOptionsPatch) applyTo(o models.RouteOptions) models.RouteOptions {
	if p.HostTags.Set {
		o.HostTags = nil
		if len(p.HostTags.Value) > 0 {
			o.HostTags = p.HostTags.Value
		}
	}
	if p.Categories.Set {
		o.Categories = nil
		if len(p.Categories.Value) > 0 {
			o.Categories = p.Categories.Value
		}
	}
	if p.TimeoutSeconds.Set {
		o.TimeoutSeconds = nil
		if !p.TimeoutSeconds.Null {
			v := p.TimeoutSeconds.Value
			o.TimeoutSeconds = &v
		}
	}
	if p.PayloadMode.Set {
		o.PayloadMode = p.PayloadMode.Value
	}
	return o
}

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

func (s *Server) afterFindingsPersisted(ctx context.Context, workspaceID string, host *models.Host, findings []models.Finding, recalcHost bool) {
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
	if s.cases != nil {
		if _, err := s.cases.ReconcileHost(ctx, workspaceID, host.ID, nil); err != nil {
			log.Printf("api: reconcile cases for host %s: %v", host.ID, err)
			s.wakeDeliveryOutboxWorkers()
			return
		}
	}
	s.dispatchFindingsAsync(workspaceID, *host, findings)
	s.wakeDeliveryOutboxWorkers()
}
