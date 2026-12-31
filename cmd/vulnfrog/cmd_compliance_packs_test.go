package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type cpTestKey struct {
	privPEM []byte
	pubPEM  []byte
	keyID   string
}

func cpTestGenerateKey(t *testing.T, label string) cpTestKey {
	t.Helper()
	privPEM, pubPEM, keyID, err := keymaterial.GenerateP256KeyPair(label)
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	return cpTestKey{privPEM: privPEM, pubPEM: pubPEM, keyID: keyID}
}

func cpTestWriteFile(t *testing.T, name string, data []byte, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func cpTestBuildPack(t *testing.T, signingKeyPEM []byte) ([]byte, compliance.EvidencePackManifest) {
	t.Helper()
	opts := compliance.EvidencePackOptions{
		WorkspaceID:   "ws-test",
		Now:           time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		Frameworks:    []string{"cis_ubuntu"},
		Policy:        models.DefaultPolicy("ws-test"),
		FrameworkEval: compliance.FrameworkEvalOptions{FindingsVisible: true},
	}
	if len(signingKeyPEM) > 0 {
		opts.SigningKeyPEM = signingKeyPEM
	}
	archive, manifest, err := compliance.BuildEvidencePack(nil, map[string]*models.Snapshot{}, nil, opts)
	if err != nil {
		t.Fatalf("BuildEvidencePack: %v", err)
	}
	return archive, manifest
}

func TestCompliancePackFrameworksTableAndJSON(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/compliance/frameworks" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"frameworks": []compliance.FrameworkInfo{
				{
					ID:             "cis_ubuntu",
					Name:           "CIS Ubuntu Linux 24.04",
					Version:        "24.04-v1.0.0",
					ControlCount:   11,
					AutomatedCount: 8,
					PartialCount:   1,
					ManualCount:    2,
				},
			},
		})
	}))
	defer srv.Close()

	h := newCLI(t)
	code, out, errOut := h.run("compliance", "frameworks", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if gotPath != "/api/v1/compliance/frameworks" || gotAuth != "Bearer test-key" {
		t.Fatalf("request path=%q auth=%q", gotPath, gotAuth)
	}
	for _, want := range []string{"ID", "NAME", "VERSION", "CONTROLS", "AUTOMATED", "PARTIAL", "MANUAL", "cis_ubuntu", "CIS Ubuntu Linux 24.04", "24.04-v1.0.0"} {
		requireContains(t, out, want)
	}

	code, out, errOut = h.run("compliance", "frameworks", "--json", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("json exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var decoded struct {
		Frameworks []compliance.FrameworkInfo `json:"frameworks"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode frameworks JSON: %v", err)
	}
	if len(decoded.Frameworks) != 1 || decoded.Frameworks[0].ID != "cis_ubuntu" || decoded.Frameworks[0].ControlCount != 11 {
		t.Fatalf("decoded frameworks = %+v", decoded.Frameworks)
	}

	code, _, _ = h.run("compliance", "frameworks", "extra", "--url", srv.URL, "--key", "test-key")
	requireCode(t, code, 2)
}

func TestCompliancePackEvaluateTableAndJSON(t *testing.T) {
	rate := 50.0
	eval := compliance.FrameworkEvaluation{
		Framework:            compliance.FrameworkInfo{ID: "cis_ubuntu", Name: "CIS Ubuntu Linux 24.04", Version: "24.04-v1.0.0"},
		EvaluatedAt:          time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		TotalHosts:           3,
		EligibleHosts:        3,
		ObservedHosts:        2,
		PassedControls:       1,
		FailedControls:       1,
		UnknownControls:      1,
		ManualReviewControls: 0,
		AutomatedPassRate:    &rate,
		Controls: []compliance.FrameworkControlResult{
			{
				ControlID:    "1.5.1",
				Title:        "Transport encryption",
				EvidenceMode: compliance.EvidenceModeAutomated,
				Status:       compliance.FrameworkStatusPass,
			},
			{
				ControlID:          "1.6.1",
				Title:              "Logical access",
				EvidenceMode:       compliance.EvidenceModePartial,
				Status:             compliance.FrameworkStatusFail,
				AutomatedSubstatus: compliance.FrameworkStatusFail,
			},
		},
	}
	var gotPath string
	var gotTags []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTags = r.URL.Query()["tag"]
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/compliance/frameworks/cis_ubuntu" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(eval)
	}))
	defer srv.Close()

	h := newCLI(t)
	code, out, errOut := h.run("compliance", "evaluate", "--framework", "cis_ubuntu", "--tag", "env=prod",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if gotPath != "/api/v1/compliance/frameworks/cis_ubuntu" || len(gotTags) != 1 || gotTags[0] != "env=prod" {
		t.Fatalf("request path=%q tags=%v", gotPath, gotTags)
	}
	for _, want := range []string{
		"Framework:", "Version:", "Hosts:", "Controls:", "Automated pass rate: 50.0%",
		"CONTROL", "MODE", "STATUS", "AUTO", "TITLE", "1.5.1", "Transport encryption", "1.6.1", "fail",
	} {
		requireContains(t, out, want)
	}

	code, out, errOut = h.run("compliance", "evaluate", "--framework", "cis_ubuntu", "--json",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("json exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var decoded compliance.FrameworkEvaluation
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode evaluation JSON: %v", err)
	}
	if decoded.Framework.ID != "cis_ubuntu" || len(decoded.Controls) != 2 || decoded.PassedControls != 1 {
		t.Fatalf("decoded evaluation = %+v", decoded)
	}

	for _, tc := range [][]string{
		{"compliance", "evaluate", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evaluate", "--framework", "cis_ubuntu", "extra", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evaluate", "--framework", "cis_ubuntu", "--tag", "bad key=x", "--url", srv.URL, "--key", "test-key"},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestCompliancePackEvidencePackLocalSigningZeroTrust(t *testing.T) {
	key := cpTestGenerateKey(t, "local-sign")
	unsignedPack, _ := cpTestBuildPack(t, nil)
	privPath := cpTestWriteFile(t, "sign.pem", key.privPEM, 0o600)

	var gotMethod, gotPath, gotAccept string
	var gotBody []byte
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAccept = r.Header.Get("Accept")
		gotHeaders = r.Header.Clone()
		body, _ := readAllBody(r)
		gotBody = body
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(unsignedPack)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "evidence.tar.gz")
	h := newCLI(t)
	code, out, errOut := h.run("compliance", "evidence-pack",
		"--out", outPath,
		"--frameworks", "cis_ubuntu, cis_rhel",
		"--include-verified",
		"--tag", "env=prod",
		"--sign-key", privPath,
		"--json",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/compliance/evidence-pack" || gotAccept != "application/gzip" {
		t.Fatalf("request method=%q path=%q accept=%q", gotMethod, gotPath, gotAccept)
	}
	var reqBody struct {
		Frameworks      []string `json:"frameworks"`
		Tags            []string `json:"tags"`
		IncludeVerified bool     `json:"include_verified"`
	}
	if err := json.Unmarshal(gotBody, &reqBody); err != nil {
		t.Fatalf("decode request body %q: %v", string(gotBody), err)
	}
	if len(reqBody.Frameworks) != 2 || reqBody.Frameworks[0] != "cis_ubuntu" || reqBody.Frameworks[1] != "cis_rhel" ||
		len(reqBody.Tags) != 1 || reqBody.Tags[0] != "env=prod" || !reqBody.IncludeVerified {
		t.Fatalf("request body = %+v", reqBody)
	}
	if strings.Contains(string(gotBody), "PRIVATE KEY") || strings.Contains(string(gotBody), strings.TrimSpace(string(key.privPEM))) {
		t.Fatal("private key material was sent in HTTP request body")
	}
	for name, values := range gotHeaders {
		for _, value := range values {
			if strings.Contains(value, "PRIVATE KEY") || strings.Contains(value, strings.TrimSpace(string(key.privPEM))) {
				t.Fatalf("private key material was sent in header %s", name)
			}
		}
	}

	requireValidJSON(t, out)
	var confirm struct {
		OK                bool   `json:"ok"`
		Out               string `json:"out"`
		Bytes             int    `json:"bytes"`
		Signed            bool   `json:"signed"`
		SigningKeyID      string `json:"signing_key_id"`
		LocallySigned     bool   `json:"locally_signed"`
		SignatureVerified bool   `json:"signature_verified"`
	}
	if err := json.Unmarshal([]byte(out), &confirm); err != nil {
		t.Fatalf("decode confirmation: %v", err)
	}
	if !confirm.OK || confirm.Out != outPath || confirm.Bytes <= 0 || !confirm.Signed || !confirm.LocallySigned ||
		confirm.SignatureVerified || confirm.SigningKeyID != key.keyID {
		t.Fatalf("confirmation = %+v", confirm)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("output mode = %o, want 600", info.Mode().Perm())
	}
	res, err := compliance.VerifyEvidencePack(outPath, key.pubPEM)
	if err != nil {
		t.Fatalf("VerifyEvidencePack: %v", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified || res.VerificationMode != compliance.VerifyModeSignedAndVerified {
		t.Fatalf("verify result = %+v", res)
	}
}

func readAllBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

func TestCompliancePackEvidencePackUnsignedHub(t *testing.T) {
	unsignedPack, _ := cpTestBuildPack(t, nil)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(unsignedPack)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "evidence.tar.gz")
	h := newCLI(t)
	code, out, errOut := h.run("compliance", "evidence-pack",
		"--out", outPath, "--frameworks", "cis_ubuntu", "--tag", "env=prod", "--json",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	var confirm map[string]any
	if err := json.Unmarshal([]byte(out), &confirm); err != nil {
		t.Fatalf("decode confirmation: %v", err)
	}
	if confirm["ok"] != true || confirm["signed"] != false || confirm["out"] != outPath ||
		confirm["signature_verified"] != false || confirm["locally_signed"] != false || confirm["source"] != "hub" {
		t.Fatalf("confirmation = %v", confirm)
	}
	if _, hasKey := confirm["signing_key_id"]; hasKey {
		t.Fatalf("unsigned confirmation unexpectedly includes signing_key_id: %v", confirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if string(data) != string(unsignedPack) {
		t.Fatal("unsigned pack bytes were altered")
	}
	res, err := compliance.VerifyEvidencePackWithOptions(outPath, compliance.EvidencePackVerifyOptions{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("verify unsigned pack: %v", err)
	}
	if !res.Valid || res.Signed || res.VerificationMode != compliance.VerifyModeIntegrityOnly {
		t.Fatalf("verify result = %+v", res)
	}

	before := requests
	for _, tc := range [][]string{
		{"compliance", "evidence-pack", "--frameworks", "cis_ubuntu", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--frameworks", "bogus", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--frameworks", "soc2", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--frameworks", "hipaa", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "extra", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--sign-key=", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--source-pubkey=", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--sign-key=", "--source-pubkey=pub.pem", "--url", srv.URL, "--key", "test-key"},
		{"compliance", "evidence-pack", "--out", filepath.Join(t.TempDir(), "x.tar.gz"), "--source-pubkey=pub.pem", "--url", srv.URL, "--key", "test-key"},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
	if requests != before {
		t.Fatalf("invalid invocations made %d HTTP requests", requests-before)
	}
}

func TestCompliancePackEvidencePackHubSignedDownloadMetadata(t *testing.T) {
	key := cpTestGenerateKey(t, "hub-signed")
	signedPack, signedManifest := cpTestBuildPack(t, key.privPEM)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("X-Vulnfrog-Signed", "true")
		w.Header().Set("X-Vulnfrog-Signing-Key-ID", key.keyID)
		_, _ = w.Write(signedPack)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "evidence.tar.gz")
	h := newCLI(t)
	code, out, errOut := h.run("compliance", "evidence-pack",
		"--out", outPath, "--frameworks", "cis_ubuntu", "--json",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var confirm struct {
		OK                bool   `json:"ok"`
		Out               string `json:"out"`
		Signed            bool   `json:"signed"`
		SigningKeyID      string `json:"signing_key_id"`
		SignatureVerified bool   `json:"signature_verified"`
		Source            string `json:"source"`
		LocallySigned     bool   `json:"locally_signed"`
	}
	if err := json.Unmarshal([]byte(out), &confirm); err != nil {
		t.Fatalf("decode confirmation: %v", err)
	}
	if !confirm.OK || confirm.Out != outPath || !confirm.Signed || confirm.SigningKeyID != key.keyID ||
		confirm.SigningKeyID != signedManifest.SigningKeyID || confirm.SignatureVerified || confirm.Source != "hub" || confirm.LocallySigned {
		t.Fatalf("hub-signed confirmation = %+v", confirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if string(data) != string(signedPack) {
		t.Fatal("hub-signed pack bytes were altered")
	}
	res, err := compliance.VerifyEvidencePackWithOptions(outPath, compliance.EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM, PubKeySupplied: true})
	if err != nil {
		t.Fatalf("verify hub-signed pack: %v", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified {
		t.Fatalf("verify hub-signed result = %+v", res)
	}
}

func TestCompliancePackEvidencePackHubSignedSourceVerification(t *testing.T) {
	newKey := cpTestGenerateKey(t, "new-sign")
	oldKey := cpTestGenerateKey(t, "old-source")
	signedPack, _ := cpTestBuildPack(t, oldKey.privPEM)
	newPrivPath := cpTestWriteFile(t, "new.pem", newKey.privPEM, 0o600)
	oldPubPath := cpTestWriteFile(t, "old-pub.pem", oldKey.pubPEM, 0o644)
	newPubPath := cpTestWriteFile(t, "new-pub.pem", newKey.pubPEM, 0o644)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(signedPack)
	}))
	defer srv.Close()

	h := newCLI(t)
	failPath := filepath.Join(t.TempDir(), "fail.tar.gz")
	code, _, errOut := h.run("compliance", "evidence-pack",
		"--out", failPath, "--sign-key", newPrivPath, "--url", srv.URL, "--key", "test-key")
	if code != 1 {
		t.Fatalf("hub-signed without source pubkey exit code = %d, want 1 (stderr: %s)", code, errOut)
	}
	if _, err := os.Stat(failPath); !os.IsNotExist(err) {
		t.Fatalf("failed re-sign unexpectedly wrote output: %v", err)
	}

	wrongSourcePath := filepath.Join(t.TempDir(), "wrong.tar.gz")
	code, _, _ = h.run("compliance", "evidence-pack",
		"--out", wrongSourcePath, "--sign-key", newPrivPath, "--source-pubkey", newPubPath,
		"--url", srv.URL, "--key", "test-key")
	if code != 1 {
		t.Fatalf("hub-signed with wrong source pubkey exit code = %d, want 1", code)
	}

	outPath := filepath.Join(t.TempDir(), "resigned.tar.gz")
	code, _, errOut = h.run("compliance", "evidence-pack",
		"--out", outPath, "--sign-key", newPrivPath, "--source-pubkey", oldPubPath, "--json",
		"--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("hub-signed with source pubkey exit code = %d, stderr: %s", code, errOut)
	}
	res, err := compliance.VerifyEvidencePack(outPath, newKey.pubPEM)
	if err != nil {
		t.Fatalf("verify re-signed output: %v", err)
	}
	if !res.Valid || !res.SignatureVerified || res.SigningKeyID != newKey.keyID {
		t.Fatalf("re-signed verify result = %+v", res)
	}
	oldRes, err := compliance.VerifyEvidencePack(outPath, oldKey.pubPEM)
	if err != nil {
		t.Fatalf("verify with old key returned error: %v", err)
	}
	if oldRes.Valid {
		t.Fatalf("re-signed output unexpectedly verified with old source key: %+v", oldRes)
	}
}

func TestCompliancePackVerifyPackOffline(t *testing.T) {
	key := cpTestGenerateKey(t, "verify-offline")
	signedPack, _ := cpTestBuildPack(t, key.privPEM)
	unsignedPack, _ := cpTestBuildPack(t, nil)
	signedPath := cpTestWriteFile(t, "signed.tar.gz", signedPack, 0o600)
	unsignedPath := cpTestWriteFile(t, "unsigned.tar.gz", unsignedPack, 0o600)
	pubPath := cpTestWriteFile(t, "pub.pem", key.pubPEM, 0o644)
	emptyPubPath := cpTestWriteFile(t, "empty.pem", nil, 0o644)

	h := newCLI(t)
	code, out, errOut := h.run("compliance", "verify-pack", signedPath, "--pubkey", pubPath)
	if code != 0 {
		t.Fatalf("signed verify exit code = %d, stderr: %s", code, errOut)
	}
	requireContains(t, out, "signed_and_verified")
	requireNotContains(t, out, "integrity_only")

	code, out, errOut = h.run("compliance", "verify-pack", signedPath, "--pubkey", pubPath, "--json")
	if code != 0 {
		t.Fatalf("signed json verify exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var res compliance.EvidencePackVerifyResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode verify JSON: %v", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified || res.VerificationMode != compliance.VerifyModeSignedAndVerified || res.SigningKeyID != key.keyID {
		t.Fatalf("verify JSON result = %+v", res)
	}

	code, out, _ = h.run("compliance", "verify-pack", unsignedPath)
	if code != 1 {
		t.Fatalf("unsigned without allow-unsigned exit code = %d, want 1", code)
	}
	requireContains(t, out, "Valid: false")

	code, out, errOut = h.run("compliance", "verify-pack", unsignedPath, "--allow-unsigned")
	if code != 0 {
		t.Fatalf("unsigned allow-unsigned exit code = %d, stderr: %s", code, errOut)
	}
	requireContains(t, out, "integrity_only (unsigned)")

	code, out, errOut = h.run("compliance", "verify-pack", unsignedPath, "--allow-unsigned", "--json")
	if code != 0 {
		t.Fatalf("unsigned allow-unsigned json exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	res = compliance.EvidencePackVerifyResult{}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode unsigned verify JSON: %v", err)
	}
	if !res.Valid || res.Signed || res.SignatureVerified || res.VerificationMode != compliance.VerifyModeIntegrityOnly {
		t.Fatalf("unsigned verify JSON result = %+v", res)
	}

	code, _, _ = h.run("compliance", "verify-pack", unsignedPath, "--pubkey", emptyPubPath, "--allow-unsigned")
	if code != 1 {
		t.Fatalf("empty pubkey with allow-unsigned exit code = %d, want 1", code)
	}
	code, _, _ = h.run("compliance", "verify-pack", signedPath, "--pubkey", emptyPubPath)
	if code != 1 {
		t.Fatalf("empty pubkey with signed pack exit code = %d, want 1", code)
	}
	code, _, _ = h.run("compliance", "verify-pack", signedPath, "--pubkey", filepath.Join(t.TempDir(), "missing.pem"))
	if code != 1 {
		t.Fatalf("missing pubkey file exit code = %d, want 1", code)
	}

	tampered := append([]byte(nil), signedPack...)
	tampered[len(tampered)-1] ^= 0xff
	tamperedPath := cpTestWriteFile(t, "tampered.tar.gz", tampered, 0o600)
	code, _, _ = h.run("compliance", "verify-pack", tamperedPath, "--pubkey", pubPath)
	if code != 1 {
		t.Fatalf("tampered signed pack exit code = %d, want 1", code)
	}
	tamperedUnsigned := append([]byte(nil), unsignedPack...)
	tamperedUnsigned[len(tamperedUnsigned)-1] ^= 0xff
	tamperedUnsignedPath := cpTestWriteFile(t, "tampered-unsigned.tar.gz", tamperedUnsigned, 0o600)
	code, _, _ = h.run("compliance", "verify-pack", tamperedUnsignedPath, "--allow-unsigned")
	if code != 1 {
		t.Fatalf("tampered unsigned pack exit code = %d, want 1", code)
	}

	for _, tc := range [][]string{
		{"compliance", "verify-pack"},
		{"compliance", "verify-pack", signedPath, unsignedPath},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestCompliancePackCryptoGraphJSONPreservesUint64Inode(t *testing.T) {
	const graphRaw = `{
  "generated_at": "2026-12-27T12:00:00Z",
  "total_hosts": 1,
  "observed_hosts": 1,
  "kex_ready": {"ready": 0, "assessed": 0, "unknown": 0, "pct": null},
  "signature_ready": {"ready": 0, "assessed": 0, "unknown": 0, "pct": null},
  "library_ready": {"ready": 0, "assessed": 0, "unknown": 0, "pct": null},
  "protocol_ready": {"ready": 0, "assessed": 0, "unknown": 0, "pct": null},
  "node_counts": {"crypto_lib": 1},
  "nodes": [{
    "id": "lib:1",
    "kind": "crypto_lib",
    "label": "libcrypto.so.3",
    "host_id": "hst-1",
    "metadata": {"inode": 9007199254740993}
  }],
  "edges": [],
  "hosts": []
}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/crypto/graph" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, graphRaw)
	}))
	defer srv.Close()

	h := newCLI(t)
	code, out, errOut := h.run("crypto", "graph", "--json", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if strings.Contains(out, "9007199254740992") {
		t.Fatalf("crypto graph JSON lost uint64 inode precision: %s", out)
	}
	var decoded struct {
		Nodes []struct {
			Metadata map[string]any `json:"metadata"`
		} `json:"nodes"`
	}
	dec := json.NewDecoder(strings.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("decode crypto graph JSON: %v", err)
	}
	if len(decoded.Nodes) != 1 {
		t.Fatalf("decoded nodes = %+v", decoded.Nodes)
	}
	inode, ok := decoded.Nodes[0].Metadata["inode"].(json.Number)
	if !ok || inode.String() != "9007199254740993" {
		t.Fatalf("inode = %#v, want json.Number(9007199254740993)", decoded.Nodes[0].Metadata["inode"])
	}
}

func TestCompliancePackLegacyDispatchUnchanged(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"compliance", "summary", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("summary exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	if len(hub.requestsFor("/api/v1/compliance/summary")) != 1 {
		t.Fatal("compliance summary did not hit /api/v1/compliance/summary")
	}

	poamPath := filepath.Join(t.TempDir(), "poam.csv")
	code, _, errOut = h.run(append([]string{"compliance", "poam", "--out", poamPath}, base...)...)
	if code != 0 {
		t.Fatalf("poam exit code = %d, stderr: %s", code, errOut)
	}
	data, err := os.ReadFile(poamPath)
	if err != nil {
		t.Fatalf("read poam: %v", err)
	}
	if string(data) != string(hub.poamCSV) {
		t.Fatalf("poam file = %q, want %q", string(data), string(hub.poamCSV))
	}
	if len(hub.requestsFor("/api/v1/compliance/poam.csv")) != 1 {
		t.Fatal("compliance poam did not hit /api/v1/compliance/poam.csv")
	}

	oscalPath := filepath.Join(t.TempDir(), "oscal.json")
	code, _, errOut = h.run(append([]string{"compliance", "oscal", "--out", oscalPath}, base...)...)
	if code != 0 {
		t.Fatalf("oscal exit code = %d, stderr: %s", code, errOut)
	}
	data, err = os.ReadFile(oscalPath)
	if err != nil {
		t.Fatalf("read oscal: %v", err)
	}
	if string(data) != string(hub.oscalJSON) {
		t.Fatalf("oscal file = %q, want %q", string(data), string(hub.oscalJSON))
	}
	if len(hub.requestsFor("/api/v1/compliance/oscal.json")) != 1 {
		t.Fatal("compliance oscal did not hit /api/v1/compliance/oscal.json")
	}
}
