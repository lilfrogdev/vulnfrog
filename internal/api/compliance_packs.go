package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type evidencePackRequest struct {
	Frameworks      []string `json:"frameworks,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	IncludeVerified bool     `json:"include_verified,omitempty"`
}

func requirePermissions(w http.ResponseWriter, p *auth.Principal, perms ...string) bool {
	if p == nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	for _, perm := range perms {
		if !p.HasPermission(perm) {
			writeError(w, http.StatusForbidden, "forbidden: missing permission "+perm)
			return false
		}
	}
	return true
}

func isCommittedCaseState(st *models.HostCaseState, snapshotID string) bool {
	return st != nil &&
		st.LatestSnapshotID == snapshotID &&
		st.VerificationSnapshotID != "" &&
		st.VerificationSnapshotID == snapshotID &&
		st.CaseGeneration > 0 &&
		st.VerificationCaseGen == st.CaseGeneration &&
		!st.CasePending
}

func (s *Server) loadHostAnalysisEvidenceAndFindings(ctx context.Context, p *auth.Principal, workspaceID string, hosts []models.Host, snapshots map[string]*models.Snapshot, tagFilter map[string]string, findingsVisible bool) ([]models.Finding, map[string]compliance.HostAnalysisEvidence, error) {
	statesBefore := make(map[string]*models.HostCaseState, len(hosts))
	for _, host := range hosts {
		if snapshots[host.ID] == nil {
			continue
		}
		st, err := s.store.GetHostCaseState(ctx, workspaceID, host.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				st = nil
			} else {
				return nil, nil, err
			}
		}
		statesBefore[host.ID] = st
	}

	var findings []models.Finding
	if len(hosts) > 0 && findingsVisible {
		hostIDs := make([]string, len(hosts))
		for i := range hosts {
			hostIDs[i] = hosts[i].ID
		}
		loaded, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostIDs: hostIDs, Tags: tagFilter})
		if err != nil {
			return nil, nil, err
		}
		findings = auth.FilterFindings(loaded, auth.HostDetailProjectionFor(p))
	}

	analysisByHost := make(map[string]compliance.HostAnalysisEvidence, len(hosts))
	for _, host := range hosts {
		snap := snapshots[host.ID]
		if snap == nil {
			continue
		}
		stateAfter, err := s.store.GetHostCaseState(ctx, workspaceID, host.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				stateAfter = nil
			} else {
				return nil, nil, err
			}
		}
		meta, err := s.store.GetSnapshotEvidenceMeta(ctx, workspaceID, snap.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				meta = nil
			} else {
				return nil, nil, err
			}
		}
		stateBefore := statesBefore[host.ID]
		caseStateCommitted := isCommittedCaseState(stateBefore, snap.ID) &&
			isCommittedCaseState(stateAfter, snap.ID) &&
			stateBefore.CaseGeneration == stateAfter.CaseGeneration &&
			stateBefore.Revision == stateAfter.Revision
		metaMatch := meta != nil && meta.SnapshotID == snap.ID
		analysisByHost[host.ID] = compliance.HostAnalysisEvidence{
			SnapshotID:         snap.ID,
			AnalysisCompleted:  caseStateCommitted,
			OSVOutcomeRecorded: caseStateCommitted && metaMatch && meta.OSVOutcomeRecorded,
			OSVFailed:          !metaMatch || meta.OSVFailed,
		}
	}
	return findings, analysisByHost, nil
}

func projectFrameworkSnapshot(snap *models.Snapshot, p *auth.Principal) *models.Snapshot {
	if snap == nil {
		return nil
	}
	canReadRuntime := p != nil && p.HasPermission(models.PermRuntimeRead)
	canReadFIM := p != nil && p.HasPermission(models.PermFIMRead)
	projected := auth.ScrubRuntimeSnapshot(snap, canReadRuntime)
	if !canReadFIM {
		if projected == snap {
			projected = auth.ProjectSnapshotForAnalysis(snap, auth.HostDetailProjection{
				CanReadRuntime:    true,
				CanReadCompliance: true,
			})
		} else {
			projected.Facts.FIM = nil
		}
	}
	return projected
}

func (s *Server) handleComplianceFrameworks(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	writeJSON(w, http.StatusOK, map[string]any{"frameworks": compliance.ListFrameworks()})
}

func (s *Server) loadWorkspaceK8sPostureSnapshots(ctx context.Context, workspaceID string) ([]store.K8sPostureSnapshot, bool, error) {
	const k8sListCap = 200
	clusters, err := s.store.ListK8sClusters(ctx, workspaceID, k8sListCap)
	if err != nil {
		return nil, false, err
	}
	truncated := false
	if len(clusters) >= k8sListCap {
		total := 0
		if err := s.store.VisitLatestK8sAttackPaths(ctx, workspaceID, func(_ json.RawMessage) (bool, error) {
			total++
			return total <= k8sListCap, nil
		}); err != nil {
			return nil, false, err
		}
		truncated = total > k8sListCap
	}
	snaps := make([]store.K8sPostureSnapshot, 0, len(clusters))
	for _, cluster := range clusters {
		snap, err := s.store.GetLatestK8sPostureSnapshot(ctx, workspaceID, cluster.ClusterName)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		snaps = append(snaps, *snap)
	}
	return snaps, truncated, nil
}

func (s *Server) handleComplianceFrameworkEvaluate(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !compliance.ValidFrameworkID(id) {
		writeError(w, http.StatusNotFound, "unknown compliance framework")
		return
	}
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	ctx := r.Context()
	if id == compliance.FrameworkCISKubernetes {
		var k8sSnapshots []store.K8sPostureSnapshot
		var k8sTruncated bool
		if len(tagFilter) == 0 {
			k8sSnapshots, k8sTruncated, err = s.loadWorkspaceK8sPostureSnapshots(ctx, p.WorkspaceID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "unable to load compliance data")
				return
			}
		}
		eval, err := compliance.EvaluateFramework(id, nil, nil, nil, compliance.FrameworkEvalOptions{
			Now:                   s.currentTime(),
			K8sSnapshots:          k8sSnapshots,
			K8sSnapshotsTruncated: k8sTruncated,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to evaluate compliance framework")
			return
		}
		if !p.HasPermission(models.PermHostsRead) {
			for i := range eval.Controls {
				eval.Controls[i].HostEvidence = nil
			}
		}
		writeJSON(w, http.StatusOK, eval)
		return
	}
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	projected := make(map[string]*models.Snapshot, len(snapshots))
	for hostID, snap := range snapshots {
		if cp := projectFrameworkSnapshot(snap, p); cp != nil {
			projected[hostID] = cp
		}
	}
	findingsVisible := p.HasPermission(models.PermFindingsRead)
	findings, analysisByHost, err := s.loadHostAnalysisEvidenceAndFindings(ctx, p, p.WorkspaceID, hosts, snapshots, tagFilter, findingsVisible)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	eval, err := compliance.EvaluateFramework(id, hosts, projected, findings, compliance.FrameworkEvalOptions{
		Now:             s.currentTime(),
		FindingsVisible: findingsVisible,
		AnalysisByHost:  analysisByHost,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to evaluate compliance framework")
		return
	}
	if !p.HasPermission(models.PermHostsRead) {
		for i := range eval.Controls {
			eval.Controls[i].HostEvidence = nil
		}
	}
	writeJSON(w, http.StatusOK, eval)
}

func (s *Server) loadCryptoProjectedSnapshots(ctx context.Context, p *auth.Principal, tagFilter map[string]string) ([]models.Host, map[string]*models.Snapshot, error) {
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		return nil, nil, err
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		return nil, nil, err
	}
	return hosts, projectCryptoSnapshots(snapshots, p), nil
}

func projectCryptoSnapshots(snapshots map[string]*models.Snapshot, p *auth.Principal) map[string]*models.Snapshot {
	projected := make(map[string]*models.Snapshot, len(snapshots))
	for hostID, snap := range snapshots {
		if cp := auth.ProjectSnapshotForCrypto(snap, p); cp != nil {
			projected[hostID] = cp
		}
	}
	return projected
}

func (s *Server) handleCryptoGraph(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !requirePermissions(w, p, models.PermComplianceRead, models.PermHostsRead) {
		return
	}
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	hosts, projected, err := s.loadCryptoProjectedSnapshots(r.Context(), p, tagFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load crypto graph data")
		return
	}
	writeJSON(w, http.StatusOK, compliance.BuildCryptoAssetGraph(hosts, projected, s.currentTime()))
}

func (s *Server) handleCryptoPlan(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !requirePermissions(w, p, models.PermComplianceRead, models.PermHostsRead) {
		return
	}
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	policy := strings.TrimSpace(r.URL.Query().Get("policy"))
	if policy == "" {
		policy = compliance.CryptoPolicyCNSA20
	}
	if !compliance.ValidCryptoPolicyID(policy) {
		writeError(w, http.StatusBadRequest, "unknown crypto policy")
		return
	}
	hosts, projected, err := s.loadCryptoProjectedSnapshots(r.Context(), p, tagFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load crypto migration plan")
		return
	}
	plan, err := compliance.BuildCryptoMigrationPlan(policy, hosts, projected, s.currentTime())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build crypto migration plan")
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func mergeEvidencePackTags(r *http.Request, bodyTags []string) (map[string]string, error) {
	pairs := append([]string(nil), r.URL.Query()["tag"]...)
	pairs = append(pairs, bodyTags...)
	tags, err := models.ParseTagPairs(pairs)
	if err != nil {
		return nil, err
	}
	if len(tags) == 0 {
		return nil, nil
	}
	return tags, nil
}

func mergeEvidencePackFrameworks(r *http.Request, bodyFrameworks []string) ([]string, error) {
	inputs := make([]string, 0, len(r.URL.Query()["frameworks"])+len(bodyFrameworks))
	for _, raw := range r.URL.Query()["frameworks"] {
		inputs = append(inputs, strings.Split(raw, ",")...)
	}
	for _, raw := range bodyFrameworks {
		inputs = append(inputs, strings.Split(raw, ",")...)
	}
	frameworks := make([]string, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, raw := range inputs {
		id := strings.TrimSpace(raw)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		frameworks = append(frameworks, id)
	}
	for _, id := range frameworks {
		if !compliance.ValidFrameworkID(id) {
			return nil, errors.New("unknown compliance framework")
		}
	}
	return frameworks, nil
}

func (s *Server) handleComplianceEvidencePack(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !requirePermissions(w, p, models.PermComplianceExport, models.PermFindingsRead, models.PermHostsRead, models.PermComplianceRead) {
		return
	}
	var req evidencePackRequest
	if err := decodeOptionalBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tagFilter, err := mergeEvidencePackTags(r, req.Tags)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	frameworks, err := mergeEvidencePackFrameworks(r, req.Frameworks)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if policy == nil {
		fallback := models.DefaultPolicy(p.WorkspaceID)
		policy = &fallback
	}
	cbomSnapshots := make(map[string]*models.Snapshot, len(snapshots))
	analysisSnapshots := make(map[string]*models.Snapshot, len(snapshots))
	proj := auth.HostDetailProjectionFor(p)
	for hostID, snap := range snapshots {
		if cp := auth.ProjectSnapshotForCBOM(snap, p); cp != nil {
			cbomSnapshots[hostID] = cp
		}
		if cp := auth.ProjectSnapshot(snap, proj); cp != nil {
			analysisSnapshots[hostID] = cp
		}
	}
	findings, analysisByHost, err := s.loadHostAnalysisEvidenceAndFindings(ctx, p, p.WorkspaceID, hosts, snapshots, tagFilter, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	var closures []compliance.VerifiedClosure
	if req.IncludeVerified {
		closures, err = s.buildComplianceClosures(ctx, p, hosts, policy)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load compliance data")
			return
		}
	}
	var k8sSnapshots []store.K8sPostureSnapshot
	var k8sTruncated bool
	if slices.Contains(frameworks, compliance.FrameworkCISKubernetes) && len(tagFilter) == 0 {
		k8sSnapshots, k8sTruncated, err = s.loadWorkspaceK8sPostureSnapshots(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load compliance data")
			return
		}
	}
	now := s.currentTime()
	archive, manifest, err := compliance.BuildEvidencePack(hosts, analysisSnapshots, findings, compliance.EvidencePackOptions{
		WorkspaceID:   p.WorkspaceID,
		ToolVersion:   version.Version,
		Frameworks:    frameworks,
		Policy:        *policy,
		Closures:      closures,
		Now:           now,
		IsKEV:         s.isKEV,
		CBOMSnapshots: cbomSnapshots,
		FrameworkEval: compliance.FrameworkEvalOptions{
			Now:                   now,
			FindingsVisible:       true,
			AnalysisByHost:        analysisByHost,
			K8sSnapshots:          k8sSnapshots,
			K8sSnapshotsTruncated: k8sTruncated,
		},
		SigningKey: s.proofSigningKey,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build evidence pack")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-evidence-pack.tar.gz"`)
	if manifest.Signed {
		w.Header().Set("X-Vulnfrog-Signed", "true")
		w.Header().Set("X-Vulnfrog-Signing-Key-ID", manifest.SigningKeyID)
	} else {
		w.Header().Set("X-Vulnfrog-Signed", "false")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}
