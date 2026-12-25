package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type hostTagsResponse struct {
	HostID string            `json:"host_id"`
	Tags   map[string]string `json:"tags"`
}

func enrollTaggedHost(t *testing.T, env *testEnv, hostname string, tags map[string]string) (string, string) {
	t.Helper()
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	var enrollResp struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         hostname,
		"os":               "linux",
		"arch":             "amd64",
		"tags":             tags,
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	return enrollResp.HostID, enrollResp.AgentToken
}

func ingestSnapshotTags(t *testing.T, env *testEnv, token string, tags map[string]string) {
	t.Helper()
	body := map[string]any{"facts": testSnapshotFacts()}
	if tags != nil {
		body["tags"] = tags
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, token, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestHostTagEndpointsAndAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, _ := enrollTaggedHost(t, env.testEnv, "tags-1", map[string]string{"env": "dev"})
	tagsPath := "/api/v1/hosts/" + hostID + "/tags"

	var got hostTagsResponse
	resp := env.request(http.MethodGet, tagsPath, nil, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if got.HostID != hostID || got.Tags["env"] != "dev" {
		t.Fatalf("unexpected initial tags: %+v", got)
	}

	var put hostTagsResponse
	resp = env.request(http.MethodPut, tagsPath, map[string]any{
		"tags": map[string]string{"env": "prod", "app/tier": "web", "owner": ""},
	}, "", &put)
	requireStatus(t, resp, http.StatusOK)
	if put.Tags["env"] != "prod" || put.Tags["app/tier"] != "web" {
		t.Fatalf("PUT tags = %+v", put.Tags)
	}
	if value, ok := put.Tags["owner"]; !ok || value != "" {
		t.Fatalf("PUT did not persist empty value: %+v", put.Tags)
	}

	var patched hostTagsResponse
	resp = env.request(http.MethodPatch, tagsPath, map[string]any{
		"set":   map[string]string{"env": "staging", "region": "eu"},
		"unset": []string{"owner"},
	}, "", &patched)
	requireStatus(t, resp, http.StatusOK)
	if patched.Tags["env"] != "staging" || patched.Tags["region"] != "eu" || patched.Tags["app/tier"] != "web" {
		t.Fatalf("PATCH tags = %+v", patched.Tags)
	}
	if _, ok := patched.Tags["owner"]; ok {
		t.Fatalf("PATCH did not unset owner: %+v", patched.Tags)
	}

	var deletedSlash hostTagsResponse
	resp = env.request(http.MethodDelete, tagsPath+"/app/tier", nil, "", &deletedSlash)
	requireStatus(t, resp, http.StatusOK)
	if _, ok := deletedSlash.Tags["app/tier"]; ok {
		t.Fatalf("DELETE did not remove slash key: %+v", deletedSlash.Tags)
	}

	var deletedKey hostTagsResponse
	resp = env.request(http.MethodDelete, tagsPath+"/region", nil, "", &deletedKey)
	requireStatus(t, resp, http.StatusOK)
	if _, ok := deletedKey.Tags["region"]; ok {
		t.Fatalf("DELETE did not remove region: %+v", deletedKey.Tags)
	}

	resp = env.request(http.MethodDelete, tagsPath+"/missing", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	manyTags := map[string]string{}
	for i := 0; i <= models.MaxHostTags; i++ {
		manyTags[string(rune('a'+i%26))+string(rune('a'+i/26))] = "v"
	}
	resp = env.request(http.MethodPut, tagsPath, map[string]any{"tags": manyTags}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPut, tagsPath, map[string]any{"tags": map[string]string{"bad key": "v"}}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPut, tagsPath, map[string]any{"tags": map[string]string{"env": "bad\nvalue"}}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPatch, tagsPath, map[string]any{"set": map[string]string{"bad key": "v"}}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPatch, tagsPath, map[string]any{"unset": []string{"bad key"}}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodDelete, tagsPath+"/bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPut, tagsPath, map[string]any{"set": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPatch, tagsPath, map[string]any{}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	missingPath := "/api/v1/hosts/hst_missing/tags"
	resp = env.request(http.MethodGet, missingPath, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodPut, missingPath, map[string]any{"tags": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodDelete, missingPath+"/env", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	res, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{
		Source:   "audit",
		Category: "host.tags.update",
		Limit:    100,
	})
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	if len(res.Events) < 3 {
		t.Fatalf("audit events = %d, want at least 3", len(res.Events))
	}
	for _, event := range res.Events {
		if event.Hostname != "server" || event.Category != "host.tags.update" {
			t.Fatalf("unexpected audit event: %+v", event)
		}
		if event.Fields["resource_id"] != hostID {
			t.Fatalf("audit resource id = %q, want %q", event.Fields["resource_id"], hostID)
		}
	}
}

func TestHostTagPermissions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsID := env.createWorkspace(t, "Tag Team", "tagteam")
	env.createRole(t, wsID, "reader", []string{models.PermHostsRead})
	env.createRole(t, wsID, "tagger", []string{models.PermHostsRead, models.PermHostsEnroll})

	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "rbac"}, "", wsID, &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	var enrollResp struct {
		HostID string `json:"host_id"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "rbac-1",
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	tagsPath := "/api/v1/hosts/" + enrollResp.HostID + "/tags"

	reader, _ := env.seedWorkspaceUser(t, wsID, "reader@example.com", "reader")
	tagger, _ := env.seedWorkspaceUser(t, wsID, "tagger@example.com", "tagger")

	var got hostTagsResponse
	resp = env.wsRequest(reader, http.MethodGet, tagsPath, nil, "", wsID, &got)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(reader, http.MethodPut, tagsPath, map[string]any{"tags": map[string]string{"env": "prod"}}, "", wsID, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(reader, http.MethodPatch, tagsPath, map[string]any{"set": map[string]string{"env": "prod"}}, "", wsID, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(reader, http.MethodDelete, tagsPath+"/env", nil, "", wsID, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(tagger, http.MethodPut, tagsPath, map[string]any{"tags": map[string]string{"env": "prod"}}, "", wsID, &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Tags["env"] != "prod" {
		t.Fatalf("tagger PUT tags = %+v", got.Tags)
	}

	// Cross-workspace isolation: default workspace cannot read or mutate wsID's host tags.
	resp = env.request(http.MethodGet, tagsPath, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodPatch, tagsPath, map[string]any{"set": map[string]string{"env": "hijack"}}, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestAgentSnapshotTagMergeSemantics(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := enrollTaggedHost(t, env, "merge-1", map[string]string{"env": "dev", "role": "web"})
	tagsPath := "/api/v1/hosts/" + hostID + "/tags"

	ingestSnapshotTags(t, env, agentToken, map[string]string{"env": "dev", "role": "web"})

	resp := env.request(http.MethodPatch, tagsPath, map[string]any{"set": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	ingestSnapshotTags(t, env, agentToken, map[string]string{"env": "staging", "region": "eu"})

	var got hostTagsResponse
	resp = env.request(http.MethodGet, tagsPath, nil, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Tags["env"] != "prod" {
		t.Fatalf("server override lost: %+v", got.Tags)
	}
	if _, ok := got.Tags["role"]; ok {
		t.Fatalf("dropped agent tag was not pruned: %+v", got.Tags)
	}
	if got.Tags["region"] != "eu" {
		t.Fatalf("new agent tag missing: %+v", got.Tags)
	}

	ingestSnapshotTags(t, env, agentToken, nil)
	var untouched hostTagsResponse
	resp = env.request(http.MethodGet, tagsPath, nil, "", &untouched)
	requireStatus(t, resp, http.StatusOK)
	if untouched.Tags["env"] != "prod" || untouched.Tags["region"] != "eu" {
		t.Fatalf("snapshot without tags wiped host tags: %+v", untouched.Tags)
	}

	ingestSnapshotTags(t, env, agentToken, map[string]string{})
	var pruned hostTagsResponse
	resp = env.request(http.MethodGet, tagsPath, nil, "", &pruned)
	requireStatus(t, resp, http.StatusOK)
	if pruned.Tags["env"] != "prod" {
		t.Fatalf("empty agent tags dropped server override: %+v", pruned.Tags)
	}
	if _, ok := pruned.Tags["region"]; ok {
		t.Fatalf("empty agent tags did not prune agent tag: %+v", pruned.Tags)
	}

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": testSnapshotFacts(),
		"tags":  map[string]string{"bad key": "v"},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestTagFiltersAcrossEndpoints(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	prodHost, prodToken := enrollTaggedHost(t, env, "prod-host", map[string]string{"env": "prod", "role": "web"})
	devHost, devToken := enrollTaggedHost(t, env, "dev-host", map[string]string{"env": "dev", "role": "api"})
	ingestSnapshotTags(t, env, prodToken, map[string]string{"env": "prod", "role": "web"})
	ingestSnapshotTags(t, env, devToken, map[string]string{"env": "dev", "role": "api"})

	hostIDs := func(hosts []models.Host) map[string]bool {
		ids := make(map[string]bool, len(hosts))
		for _, host := range hosts {
			ids[host.ID] = true
		}
		return ids
	}

	var hostsResp struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp := env.request(http.MethodGet, "/api/v1/hosts?tag=env=prod", nil, "", &hostsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(hostsResp.Hosts) != 1 || hostsResp.Hosts[0].ID != prodHost {
		t.Fatalf("tag=env=prod hosts = %+v", hostsResp.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts?tag=env=prod&tag=role=web", nil, "", &hostsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(hostsResp.Hosts) != 1 || hostsResp.Hosts[0].ID != prodHost {
		t.Fatalf("AND filter hosts = %+v", hostsResp.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts?tag=env=dev&tag=role=web", nil, "", &hostsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(hostsResp.Hosts) != 0 {
		t.Fatalf("mismatched AND filter hosts = %+v", hostsResp.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts?tag=role", nil, "", &hostsResp)
	requireStatus(t, resp, http.StatusOK)
	if ids := hostIDs(hostsResp.Hosts); len(ids) != 2 || !ids[prodHost] || !ids[devHost] {
		t.Fatalf("key-only filter hosts = %+v", hostsResp.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts?tag=bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview?tag=env=prod", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.HostCount != 1 || len(overview.Hosts) != 1 || overview.Hosts[0].ID != prodHost {
		t.Fatalf("overview tag filter = %+v", overview)
	}
	for _, ev := range overview.RecentDrift {
		if ev.HostID != prodHost {
			t.Fatalf("overview tag filter leaked drift for host %q", ev.HostID)
		}
	}

	resp = env.request(http.MethodGet, "/api/v1/overview?tag=bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var findingsResp struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?tag=env=prod", nil, "", &findingsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(findingsResp.Findings) == 0 {
		t.Fatal("expected findings for prod host")
	}
	for _, finding := range findingsResp.Findings {
		if finding.HostID != prodHost {
			t.Fatalf("findings tag filter leaked host %q", finding.HostID)
		}
	}

	resp = env.request(http.MethodGet, "/api/v1/findings?tag=bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var summary models.ComplianceSummary
	resp = env.request(http.MethodGet, "/api/v1/compliance?tag=env=prod", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.TotalHosts != 1 {
		t.Fatalf("compliance total hosts = %d, want 1", summary.TotalHosts)
	}
	for _, row := range summary.HostMatrix {
		if row.HostID != prodHost {
			t.Fatalf("compliance tag filter leaked host %q", row.HostID)
		}
	}

	resp = env.request(http.MethodGet, "/api/v1/compliance/summary?tag=env=dev", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)
	if summary.TotalHosts != 1 || len(summary.HostMatrix) != 1 || summary.HostMatrix[0].HostID != devHost {
		t.Fatalf("compliance summary tag filter = %+v", summary)
	}

	resp = env.request(http.MethodGet, "/api/v1/compliance/poam.csv?tag=env=prod", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/compliance/oscal.json?tag=env=prod", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodGet, "/api/v1/compliance?tag=bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var crypto models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto?tag=env=prod", nil, "", &crypto)
	requireStatus(t, resp, http.StatusOK)
	if len(crypto.Hosts) != 1 || crypto.Hosts[0].HostID != prodHost {
		t.Fatalf("crypto tag filter hosts = %+v", crypto.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/crypto?tag=role", nil, "", &crypto)
	requireStatus(t, resp, http.StatusOK)
	if len(crypto.Hosts) != 2 {
		t.Fatalf("crypto key-only filter hosts = %+v", crypto.Hosts)
	}

	resp = env.request(http.MethodGet, "/api/v1/crypto?tag=bad%20key", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}
