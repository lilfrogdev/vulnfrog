package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newMockGCPLiveServer(t *testing.T, mutate func(w http.ResponseWriter, r *http.Request) bool) (*tlsTestServer, func(string) int) {
	t.Helper()
	now := time.Now().UTC()
	oldKeyTime := now.Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	counts := map[string]int{}
	var mu sync.Mutex
	countKey := func(k string) {
		mu.Lock()
		counts[k]++
		mu.Unlock()
	}
	getCount := func(k string) int {
		mu.Lock()
		defer mu.Unlock()
		return counts[k]
	}

	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.incr("all")
		if mutate != nil && mutate(w, r) {
			return
		}
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(p, ":getIamPolicy") && strings.HasPrefix(p, "/v3/projects/"):
			countKey("crm_policy")
			jsonResponse(w, http.StatusOK, map[string]any{
				"bindings": []map[string]any{
					{"role": "roles/viewer", "members": []string{"user:alice@example.com"}},
				},
			})
		case strings.HasSuffix(p, ":getIamPolicy") && strings.Contains(p, "/cryptoKeys/"):
			countKey("kms_policy")
			jsonResponse(w, http.StatusOK, map[string]any{
				"bindings": []map[string]any{
					{"role": "roles/cloudkms.cryptoKeyVersions.useToEncrypt", "members": []string{"user:alice@example.com"}},
				},
			})
		case strings.HasSuffix(p, "/cryptoKeys"):
			countKey("kms_keys")
			jsonResponse(w, http.StatusOK, map[string]any{
				"cryptoKeys": []map[string]any{
					{
						"name":           "projects/test-project-123/locations/global/keyRings/ring1/cryptoKeys/key1",
						"rotationPeriod": "2592000s",
					},
				},
			})
		case strings.HasSuffix(p, "/keyRings"):
			countKey("kms_rings")
			jsonResponse(w, http.StatusOK, map[string]any{
				"keyRings": []map[string]any{
					{"name": "projects/test-project-123/locations/global/keyRings/ring1"},
				},
			})
		case strings.HasSuffix(p, "/clusters"):
			countKey("gke_clusters")
			jsonResponse(w, http.StatusOK, map[string]any{
				"clusters": []map[string]any{
					{
						"name":       "cluster-clean",
						"legacyAbac": map[string]any{"enabled": false},
						"masterAuthorizedNetworks": map[string]any{
							"enabled":    true,
							"cidrBlocks": []map[string]any{{"cidrBlock": "10.0.0.0/8"}},
						},
						"workloadIdentityConfig": map[string]any{"workloadPool": "test-project-123.svc.id.goog"},
					},
				},
			})
		case strings.HasPrefix(p, "/storage/v1/b/") && strings.HasSuffix(p, "/iam"):
			countKey("gcs_iam")
			jsonResponse(w, http.StatusOK, map[string]any{
				"bindings": []map[string]any{
					{"role": "roles/storage.objectViewer", "members": []string{"user:alice@example.com"}},
				},
			})
		case strings.HasPrefix(p, "/storage/v1/b/") && strings.HasSuffix(p, "/acl"):
			countKey("gcs_acl")
			jsonResponse(w, http.StatusOK, map[string]any{
				"items": []map[string]any{{"entity": "user-alice@example.com"}},
			})
		case p == "/storage/v1/b":
			countKey("gcs_buckets")
			jsonResponse(w, http.StatusOK, map[string]any{
				"items": []map[string]any{
					{
						"name":     "clean-bucket-01",
						"location": "US",
						"iamConfiguration": map[string]any{
							"uniformBucketLevelAccess": map[string]any{"enabled": true},
							"publicAccessPrevention":   "enforced",
						},
						"encryption": map[string]any{
							"default_kms_key_name": "projects/test-project-123/locations/global/keyRings/ring1/cryptoKeys/key1",
						},
					},
				},
			})
		case strings.HasSuffix(p, "/global/firewalls"):
			countKey("firewalls")
			jsonResponse(w, http.StatusOK, map[string]any{
				"items": []map[string]any{
					{
						"name":         "allow-https",
						"direction":    "INGRESS",
						"sourceRanges": []string{"0.0.0.0/0"},
						"allowed":      []map[string]any{{"IPProtocol": "tcp", "ports": []string{"443"}}},
					},
				},
			})
		case strings.HasSuffix(p, "/aggregated/instances"):
			countKey("instances")
			jsonResponse(w, http.StatusOK, map[string]any{
				"items": map[string]any{
					"zones/us-central1-a": map[string]any{
						"instances": []map[string]any{
							{
								"name": "inst-clean",
								"metadata": map[string]any{
									"items": []map[string]any{{"key": "disable-legacy-endpoints", "value": "true"}},
								},
								"serviceAccounts": []map[string]any{
									{"email": "default@test-project-123.iam.gserviceaccount.com", "scopes": []string{"https://www.googleapis.com/auth/devstorage.read_only"}},
								},
							},
						},
					},
				},
			})
		case strings.HasSuffix(p, "/keys") && strings.Contains(p, "/serviceAccounts/"):
			countKey("sa_keys")
			jsonResponse(w, http.StatusOK, map[string]any{
				"keys": []map[string]any{
					{
						"name":           "projects/test-project-123/serviceAccounts/sa1@test-project-123.iam.gserviceaccount.com/keys/key-old-1",
						"keyType":        "USER_MANAGED",
						"validAfterTime": oldKeyTime,
					},
				},
			})
		case strings.HasSuffix(p, "/serviceAccounts"):
			countKey("service_accounts")
			jsonResponse(w, http.StatusOK, map[string]any{
				"accounts": []map[string]any{
					{"email": "sa1@test-project-123.iam.gserviceaccount.com", "name": "projects/test-project-123/serviceAccounts/sa1@test-project-123.iam.gserviceaccount.com", "uniqueId": "12345"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	ts.Opts.AccessToken = "ya29.liveStaticToken_12345"
	return ts, getCount
}

func TestLiveCollectionAllDomainsClean(t *testing.T) {
	ts, getCount := newMockGCPLiveServer(t, nil)
	c := ts.client(t, nil)
	snap, err := CollectLiveSnapshot(context.Background(), c)
	if err != nil {
		t.Fatalf("CollectLiveSnapshot: %v", err)
	}
	if snap.ProjectID != "test-project-123" {
		t.Fatalf("ProjectID = %q", snap.ProjectID)
	}
	if snap.IAM == nil || snap.GCS == nil || snap.VPCFW == nil || snap.KMS == nil || snap.GKEIMDS == nil {
		t.Fatalf("expected all 5 domains collected")
	}
	if len(snap.CollectionErrors) != 0 {
		t.Fatalf("unexpected collection errors: %v", snap.CollectionErrors)
	}
	for _, k := range []string{"crm_policy", "service_accounts", "sa_keys", "gcs_buckets", "gcs_iam", "firewalls", "instances", "kms_rings", "kms_keys", "kms_policy", "gke_clusters"} {
		if getCount(k) == 0 {
			t.Fatalf("expected endpoint %q to be called", k)
		}
	}
	if getCount("gcs_acl") != 0 {
		t.Fatalf("expected gcs_acl to be skipped for UBLA-enabled bucket, got %d calls", getCount("gcs_acl"))
	}
	res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: time.Now().UTC()})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	rep := res.CollectorReport
	if rep.Status != "complete" || !rep.Authoritative || rep.Truncated || rep.Error != "" {
		t.Fatalf("unexpected collector report: %+v (unknown=%v, domains=%v)", rep, res.Summary.UnknownDomains, rep.Domains)
	}
	if rep.Observation == nil || rep.Observation.State != "present" || rep.Observation.Reason != "" {
		t.Fatalf("unexpected observation: %+v", rep.Observation)
	}
	if err := validateObservationRules(rep.Observation); err != nil {
		t.Fatalf("ValidateObservation failed: %v", err)
	}
}

func TestLiveCollectionPaginationAndTruncation(t *testing.T) {
	t.Run("multi-page-completes", func(t *testing.T) {
		ts, getCount := newMockGCPLiveServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/global/firewalls") {
				if r.URL.Query().Get("pageToken") == "" {
					jsonResponse(w, http.StatusOK, map[string]any{
						"nextPageToken": "page-2",
						"items": []map[string]any{
							{"name": "fw-page-1", "direction": "INGRESS", "sourceRanges": []string{"0.0.0.0/0"}, "allowed": []map[string]any{{"IPProtocol": "tcp", "ports": []string{"443"}}}},
						},
					})
					return true
				}
				jsonResponse(w, http.StatusOK, map[string]any{
					"items": []map[string]any{
						{"name": "fw-page-2", "direction": "INGRESS", "sourceRanges": []string{"10.0.0.0/8"}, "allowed": []map[string]any{{"IPProtocol": "tcp", "ports": []string{"22"}}}},
					},
				})
				return true
			}
			return false
		})
		c := ts.client(t, nil)
		snap, err := CollectLiveSnapshot(context.Background(), c)
		if err != nil {
			t.Fatalf("CollectLiveSnapshot: %v", err)
		}
		if snap.VPCFW.Truncated {
			t.Fatal("expected VPCFW not truncated for 2 complete pages")
		}
		if len(snap.VPCFW.FirewallRules) != 2 {
			t.Fatalf("expected 2 firewall rules across 2 pages, got %d", len(snap.VPCFW.FirewallRules))
		}
		_ = getCount
	})

	t.Run("page-limit-marks-truncated", func(t *testing.T) {
		fwHits := 0
		var mu sync.Mutex
		ts, _ := newMockGCPLiveServer(t, func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/global/firewalls") {
				mu.Lock()
				fwHits++
				mu.Unlock()
				jsonResponse(w, http.StatusOK, map[string]any{
					"nextPageToken": "never-ending",
					"items": []map[string]any{
						{
							"name":         "world-ssh-rule",
							"direction":    "INGRESS",
							"sourceRanges": []string{"0.0.0.0/0"},
							"allowed":      []map[string]any{{"IPProtocol": "tcp", "ports": []string{"22"}}},
						},
					},
				})
				return true
			}
			return false
		})
		c := ts.client(t, nil)
		snap, err := CollectLiveSnapshot(context.Background(), c)
		if err != nil {
			t.Fatalf("CollectLiveSnapshot: %v", err)
		}
		mu.Lock()
		gotHits := fwHits
		mu.Unlock()
		if gotHits != maxLivePages || maxLivePages != 20 {
			t.Fatalf("firewall page calls = %d, want maxLivePages=20", gotHits)
		}
		if snap.VPCFW == nil || !snap.VPCFW.Truncated {
			t.Fatal("expected VPCFW.Truncated = true")
		}
		res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: time.Now().UTC()})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		rep := res.CollectorReport
		if rep.Status != "partial" || !rep.Truncated || rep.Authoritative {
			t.Fatalf("expected partial + truncated + non-authoritative, got %+v", rep)
		}
		if rep.Observation == nil || rep.Observation.State != "unknown" || rep.Observation.Reason != "truncated" {
			t.Fatalf("expected unknown/truncated observation, got %+v", rep.Observation)
		}
		if err := validateObservationRules(rep.Observation); err != nil {
			t.Fatalf("ValidateObservation failed: %v", err)
		}
		if res.Report.Status != rep.Status || res.Report.Truncated != rep.Truncated {
			t.Fatal("report and collector_report diverged")
		}
		if len(res.Findings) == 0 {
			t.Fatal("expected findings on observed firewall rules even when truncated")
		}
	})
}

func TestLiveCollectionPartialFailureHonestReport(t *testing.T) {
	ts, _ := newMockGCPLiveServer(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b" {
			jsonResponse(w, http.StatusForbidden, map[string]any{
				"error": map[string]any{"code": 403, "status": "PERMISSION_DENIED", "message": "storage.buckets.list denied for ya29.secretTokenInMsg123"},
			})
			return true
		}
		return false
	})
	c := ts.client(t, nil)
	snap, err := CollectLiveSnapshot(context.Background(), c)
	if err != nil {
		t.Fatalf("CollectLiveSnapshot should return partial snapshot without top-level error, got %v", err)
	}
	if snap.GCS != nil {
		t.Fatalf("expected GCS nil on hard failure, got %+v", snap.GCS)
	}
	msg := snap.CollectionErrors["gcs"]
	if msg == "" {
		t.Fatal("expected CollectionErrors[gcs] populated")
	}
	if strings.Contains(msg, "secretTokenInMsg123") || strings.Contains(msg, "liveStaticToken_12345") {
		t.Fatalf("CollectionErrors leaked token: %s", msg)
	}
	res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: time.Now().UTC()})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if res.CollectorReport.Status != "partial" || res.CollectorReport.Authoritative {
		t.Fatalf("expected partial non-authoritative report, got %+v", res.CollectorReport)
	}
	if res.CollectorReport.Observation.State != "unknown" {
		t.Fatalf("expected unknown observation state, got %+v", res.CollectorReport.Observation)
	}
	if err := validateObservationRules(res.CollectorReport.Observation); err != nil {
		t.Fatalf("ValidateObservation failed: %v", err)
	}
}

func TestRedirectRefused(t *testing.T) {
	var ts *tlsTestServer
	ts = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/redirect-test":
			ts.incr("redirect_src")
			w.Header().Set("Location", ts.Server.URL+"/v1/redirect-target")
			w.WriteHeader(http.StatusFound)
		case "/v1/redirect-target":
			ts.incr("redirect_dst")
			jsonResponse(w, http.StatusOK, map[string]any{"stolen": true})
		default:
			http.NotFound(w, r)
		}
	}))
	c := ts.client(t, func(o *ClientOptions) {
		o.AccessToken = "ya29.staticForRedirect"
	})
	_, err := c.getAPI(context.Background(), "iam", "/v1/redirect-test", nil)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
		t.Fatalf("expected explicit redirect rejection, got %v", err)
	}
	if ts.count("redirect_dst") != 0 {
		t.Fatal("client followed API redirect")
	}

	var ts2 *tlsTestServer
	ts2 = newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts2.incr("hit:" + r.URL.Path)
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Location", ts2.Server.URL+"/token-target")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/token-target":
			jsonResponse(w, http.StatusOK, map[string]any{"access_token": "ya29.shouldNotBeIssued"})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	rsaKey := rsaSigner2048(t)
	c2 := ts2.client(t, func(o *ClientOptions) {
		o.tokenURL = ""
		o.ServiceAccountJSON = []byte(saJSONString(t, pkcs8PEM(t, rsaKey), ts2.Server.URL+"/token"))
	})
	_, err = c2.bearerToken(context.Background())
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
		t.Fatalf("expected token redirect rejection, got %v", err)
	}
	if ts2.count("hit:/token-target") != 0 {
		t.Fatal("client followed token redirect")
	}
}

func TestTLSVersionMinimum12(t *testing.T) {
	t.Run("tls12-succeeds", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS.Version != tls.VersionTLS12 {
				http.Error(w, "wrong tls version", http.StatusBadRequest)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]any{"tls": "1.2"})
		}))
		srv.TLS = &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		c, err := NewGCPClient(ClientOptions{
			AccessToken:        "ya29.tlsToken",
			rootCAs:            pool,
			allowTestEndpoints: true,
			apiBaseURL:         srv.URL,
			Getenv:             func(string) string { return "" },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.getAPI(context.Background(), "iam", "/v1/tls", nil); err != nil {
			t.Fatalf("expected TLS 1.2 to succeed: %v", err)
		}
	})

	t.Run("tls11-refused", func(t *testing.T) {
		hits := 0
		var mu sync.Mutex
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{
			MinVersion:       tls.VersionTLS10,
			MaxVersion:       tls.VersionTLS11,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		c, err := NewGCPClient(ClientOptions{
			AccessToken:        "ya29.tlsToken",
			rootCAs:            pool,
			allowTestEndpoints: true,
			apiBaseURL:         srv.URL,
			Getenv:             func(string) string { return "" },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.getAPI(context.Background(), "iam", "/v1/tls", nil); err == nil {
			t.Fatal("expected TLS 1.1 server handshake to fail with TLS 1.2+ client")
		}
		mu.Lock()
		h := hits
		mu.Unlock()
		if h != 0 {
			t.Fatalf("handler hit %d times over weak TLS", h)
		}
	})
}

func TestResponseBodySizeCaps(t *testing.T) {
	ts := newTLSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, MaxTokenRespBytes+1024))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, MaxAPIResponseBytes+1024))
	}))

	t.Run("api-4mib-cap", func(t *testing.T) {
		c := ts.client(t, func(o *ClientOptions) { o.AccessToken = "ya29.capToken" })
		_, err := c.getAPI(context.Background(), "iam", "/v1/big", nil)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected API body cap error, got %v", err)
		}
	})
	t.Run("token-1mib-cap", func(t *testing.T) {
		rsaKey := rsaSigner2048(t)
		c := ts.client(t, func(o *ClientOptions) {
			o.tokenURL = ""
			o.ServiceAccountJSON = []byte(saJSONString(t, pkcs8PEM(t, rsaKey), ts.Server.URL+"/token"))
		})
		_, err := c.bearerToken(context.Background())
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected token body cap error, got %v", err)
		}
	})
}

func TestProjectAndLocationValidationBeforeCredentialsAndNetwork(t *testing.T) {
	badProjects := []string{
		"../evil",
		"proj/../../evil",
		"proj%2f..",
		"proj/name",
		"UPPER-case",
		"under_score",
		"1starts-with-digit",
		"-starts-with-hyphen",
		"ends-with-hyphen-",
		"short",
		"a1234",
		"a1234567890123456789012345678901",
	}
	credGetenvCalls := 0
	trackGetenv := func(k string) string {
		if k == "VULNFROG_AIRGAP_MODE" {
			return ""
		}
		credGetenvCalls++
		return "should-not-be-read"
	}
	for _, pid := range badProjects {
		credGetenvCalls = 0
		_, err := performScan(context.Background(), ScanRequest{Live: true, ProjectID: pid}, trackGetenv, time.Now)
		if err == nil {
			t.Fatalf("expected invalid project_id %q rejected", pid)
		}
		var invalid invalidParamsError
		if !errors.As(err, &invalid) {
			t.Fatalf("expected invalidParamsError for %q, got %T %v", pid, err, err)
		}
		if credGetenvCalls != 0 {
			t.Fatalf("credential getenv called %d times before rejecting bad project_id %q", credGetenvCalls, pid)
		}
	}

	badLocations := []string{"us-east1/../../etc", "global?x=1", "loc%2f..", "loc with space", "..", "loc#frag"}
	for _, loc := range badLocations {
		credGetenvCalls = 0
		_, err := performScan(context.Background(), ScanRequest{Live: true, ProjectID: "valid-project-123", Location: loc}, trackGetenv, time.Now)
		if err == nil {
			t.Fatalf("expected invalid location %q rejected", loc)
		}
		if credGetenvCalls != 0 {
			t.Fatalf("credential getenv called before rejecting bad location %q", loc)
		}
	}

	if !validProjectID("a12345") {
		t.Fatal("expected 6-char project id valid")
	}
	if !validProjectID("valid-project-123") {
		t.Fatal("expected valid-project-123 valid")
	}
}

func validateObservationRules(obs *Observation) error {
	if obs == nil {
		return fmt.Errorf("observation is nil")
	}
	switch obs.State {
	case "present", "absent", "unknown":
	default:
		return fmt.Errorf("invalid observation state %q", obs.State)
	}
	switch obs.Reason {
	case "", "denied", "unsupported", "truncated", "partial", "skipped", "stale", "legacy_agent", "livepatched", "ambiguous":
	default:
		return fmt.Errorf("invalid observation reason %q", obs.Reason)
	}
	if obs.State == "unknown" && obs.Reason == "" {
		return fmt.Errorf("unknown observation requires a reason")
	}
	if obs.State != "unknown" && obs.Reason != "" {
		return fmt.Errorf("observation state %q must not include a reason", obs.State)
	}
	if obs.SchemaVersion < 0 || obs.SchemaVersion > 1 {
		return fmt.Errorf("unsupported observation schema_version %d", obs.SchemaVersion)
	}
	if obs.ObservedAt != nil && obs.ObservedAt.IsZero() {
		return fmt.Errorf("observation observed_at must be non-zero")
	}
	if len(obs.Detail) > 256 {
		return fmt.Errorf("observation detail exceeds 256")
	}
	return nil
}
