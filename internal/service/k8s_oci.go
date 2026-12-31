package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

// Scrub decoded values so a redaction can never break JSON quoting.
func scrubScanValue(value any) any {
	switch v := value.(type) {
	case string:
		return secret.ScrubSecrets(v)
	case []any:
		for i := range v {
			v[i] = scrubScanValue(v[i])
		}
	case map[string]any:
		for k, item := range v {
			v[k] = scrubScanValue(item)
		}
	}
	return value
}

func scrubScanPayload(raw []byte) (map[string]any, error) {
	if len(raw) > store.MaxK8sOCIJSONBytes {
		return nil, store.ErrK8sOCITooLarge
	}
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return nil, err
	}
	scrubScanValue(payload)
	return payload, nil
}

func PersistK8sEvaluation(ctx context.Context, st store.K8sOCIStore, rec store.K8sPostureSnapshot, raw []byte) error {
	payload, err := scrubScanPayload(raw)
	if err != nil {
		return err
	}
	rec.ClusterName = secret.ScrubSecrets(rec.ClusterName)
	rec.CloudProvider = secret.ScrubSecrets(rec.CloudProvider)
	for _, field := range []string{"posture", "audit"} {
		if report, ok := payload[field].(map[string]any); ok && report["findings"] == nil {
			report["findings"] = []any{}
		}
	}
	if payload["warnings"] == nil {
		payload["warnings"] = []string{}
	}
	if payload["attack_paths"] == nil {
		payload["attack_paths"] = []any{}
	}
	for key, dst := range map[string]*json.RawMessage{
		"posture": &rec.PostureJSON, "audit": &rec.AuditJSON,
		"attack_paths": &rec.AttackPathsJSON, "warnings": &rec.WarningsJSON,
	} {
		*dst, err = json.Marshal(payload[key])
		if err != nil {
			return err
		}
	}
	return st.SaveK8sPostureSnapshot(ctx, rec)
}

type K8sPosture struct {
	store.K8sPostureSnapshot
	Posture  *k8s.PostureReport `json:"posture"`
	Audit    *k8s.AuditReport   `json:"audit"`
	Warnings []string           `json:"warnings"`
	Drift    *k8s.PostureDrift  `json:"drift,omitempty"`
}

func LatestK8sPosture(ctx context.Context, st store.K8sOCIStore, workspaceID, cluster string) (*K8sPosture, error) {
	rows, err := st.ListK8sPostureSnapshots(ctx, workspaceID, cluster, 2)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, store.ErrNotFound
	}
	result := &K8sPosture{K8sPostureSnapshot: rows[0]}
	if err := json.Unmarshal(rows[0].PostureJSON, &result.Posture); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rows[0].AuditJSON, &result.Audit); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rows[0].WarningsJSON, &result.Warnings); err != nil {
		return nil, err
	}
	if len(rows) == 2 {
		var previous *k8s.PostureReport
		if err := json.Unmarshal(rows[1].PostureJSON, &previous); err != nil {
			return nil, err
		}
		result.Drift = k8s.ComparePostureReports(previous, result.Posture)
	}
	return result, nil
}

func PersistOCIScan(ctx context.Context, st store.K8sOCIStore, rec store.OCIScanMetadata, report oci.ScanReport, raw []byte) error {
	payload, err := scrubScanPayload(raw)
	if err != nil {
		return err
	}
	rec.ReportJSON, err = json.Marshal(payload)
	if err != nil {
		return err
	}
	img, summary := report.Image, report.Summary
	if img.Reference != "" {
		rec.ImageRef = img.Reference
	}
	if img.Digest != "" {
		rec.ImageDigest = img.Digest
	}
	if platform := oci.NormalizePlatform(img.OS, img.Arch, img.Variant); platform != "" {
		rec.Platform = platform
	} else {
		rec.Platform = strings.ToLower(strings.TrimSpace(rec.Platform))
	}
	if ref, err := oci.ParseReference(rec.ImageRef); err == nil {
		rec.Registry, rec.Repository = ref.Registry, ref.Repository
	}
	if img.Registry != "" {
		rec.Registry = img.Registry
	}
	if img.Repository != "" {
		rec.Repository = img.Repository
	}
	rec.Registry = secret.ScrubSecrets(strings.ToLower(strings.TrimSpace(rec.Registry)))
	rec.Repository = secret.ScrubSecrets(strings.TrimSpace(rec.Repository))
	rec.ImageRef = secret.ScrubSecrets(strings.TrimSpace(rec.ImageRef))
	rec.Platform = secret.ScrubSecrets(rec.Platform)
	rec.ImageDigest = strings.ToLower(strings.TrimSpace(rec.ImageDigest))
	if rec.ImageDigest == "" {
		identity := rec.ImageRef
		if identity == "" && rec.Repository != "" {
			if rec.Registry != "" {
				identity = rec.Registry + "/" + rec.Repository
			} else {
				identity = rec.Repository
			}
		}
		if identity != "" {
			rec.ImageDigest = fmt.Sprintf("ref:%x", sha256.Sum256([]byte(identity)))
		} else {
			h := sha256.New()
			h.Write([]byte("anonymous:"))
			h.Write([]byte(rec.Registry))
			h.Write([]byte{0})
			h.Write([]byte(rec.Platform))
			h.Write([]byte{0})
			h.Write(rec.ReportJSON)
			rec.ImageDigest = fmt.Sprintf("ref:%x", h.Sum(nil))
		}
	}
	rec.ScannedAt, rec.Complete = report.ScannedAt, report.Complete
	rec.TotalPackages, rec.TotalVulns = summary.TotalPackages, summary.TotalVulns
	rec.CriticalVulns, rec.HighVulns = summary.Critical, summary.High
	rec.MediumVulns, rec.LowVulns = summary.Medium, summary.Low
	rec.VEXSuppressed = summary.VEXSuppressed
	return st.UpsertOCIScanMetadata(ctx, rec)
}
