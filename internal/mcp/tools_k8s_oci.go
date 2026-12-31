package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) registerK8sOCITools() {
	posturePerms := []string{models.PermScansEvaluate, models.PermComplianceRead}
	imagePerms := []string{models.PermScansEvaluate, models.PermFindingsRead}
	limit := integerSchema("Maximum results, default 50 and maximum 200.", 1)
	cluster := stringSchema("Cluster name.")
	severity := stringSchema("Filter by severity.")
	digest := stringSchema("Image digest or persisted reference key.")
	platform := stringSchema("Platform in os/arch[/variant] format.")
	s.add(&tool{name: "list_k8s_clusters", description: "List the latest Kubernetes evaluation summary per cluster.", anyPerms: posturePerms,
		inputSchema: objectSchema(map[string]any{"limit": limit}), run: s.listK8sClusters})
	s.add(&tool{name: "get_k8s_posture", description: "Get the latest Kubernetes posture, audit findings and drift from the preceding evaluation.", anyPerms: posturePerms,
		inputSchema: objectSchema(map[string]any{"cluster_name": cluster, "compact": boolSchema("Return summaries and drift without individual findings.")}, "cluster_name"), run: s.getK8sPosture})
	s.register("get_k8s_attack_paths", "Get visible Kubernetes and OCI attack paths from the latest evaluation of one or all clusters.", models.PermFindingsRead,
		objectSchema(map[string]any{"cluster_name": cluster, "severity": severity, "limit": limit}), s.getK8sAttackPaths)
	s.add(&tool{name: "list_oci_images", description: "List persisted OCI image scan summaries by digest and platform.", anyPerms: imagePerms,
		inputSchema: objectSchema(map[string]any{
			"registry": stringSchema("Registry host."), "repository": stringSchema("Repository name."),
			"digest": digest, "platform": platform, "query": stringSchema("Literal substring of an image identifier or platform."), "limit": limit,
		}), run: s.listOCIImages})
	s.add(&tool{name: "get_oci_image_findings", description: "Get the latest OCI scan for a digest or exact image reference, including vulnerabilities, VEX suppressions and visible containers.", anyPerms: imagePerms,
		inputSchema: objectSchema(map[string]any{"digest": digest, "image_ref": stringSchema("Exact image reference, required without digest."),
			"platform": platform, "severity": severity, "limit": limit}), run: s.getOCIImageFindings})
}

func (s *Server) listK8sClusters(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Limit int `json:"limit"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	limit, err := toolLimit(args.Limit, 200)
	if err != nil {
		return nil, err
	}
	clusters, err := s.store.ListK8sClusters(ctx, p.WorkspaceID, limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"clusters": nonNilToolSlice(clusters)}, nil
}

func (s *Server) getK8sPosture(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Cluster string `json:"cluster_name"`
		Compact bool   `json:"compact"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	if err := requireValue("cluster_name", args.Cluster); err != nil {
		return nil, err
	}
	result, err := service.LatestK8sPosture(ctx, s.store, p.WorkspaceID, strings.TrimSpace(args.Cluster))
	if err != nil {
		return nil, err
	}
	if args.Compact {
		if result.Posture != nil {
			result.Posture.Findings = []k8s.PostureFinding{}
		}
		if result.Audit != nil {
			result.Audit.Findings = []k8s.AuditFinding{}
		}
	}
	return result, nil
}

func (s *Server) getK8sAttackPaths(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Cluster  string `json:"cluster_name"`
		Severity string `json:"severity"`
		Limit    int    `json:"limit"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	projection := auth.HostDetailProjectionFor(p)
	if !projection.CanReadAttackSurface {
		return nil, auth.ErrForbidden
	}
	severity, err := optionalSeverity(args.Severity)
	if err != nil {
		return nil, err
	}
	limit, err := toolLimit(args.Limit, 200)
	if err != nil {
		return nil, err
	}
	out := make([]models.AttackPath, 0, limit)
	visit := func(raw json.RawMessage) (bool, error) {
		var paths models.AttackPathsResponse
		if err := json.Unmarshal(raw, &paths.Paths); err != nil {
			return false, errors.New("invalid stored attack paths")
		}
		visible := auth.ProjectAttackPathsResponse(&paths, projection)
		if visible == nil {
			return false, auth.ErrForbidden
		}
		for _, path := range visible.Paths {
			if severity != "" && path.Severity != severity {
				continue
			}
			out = append(out, path)
			if len(out) == limit {
				return false, nil
			}
		}
		return true, nil
	}
	if name := strings.TrimSpace(args.Cluster); name != "" {
		rec, err := s.store.GetLatestK8sPostureSnapshot(ctx, p.WorkspaceID, name)
		if err != nil {
			return nil, err
		}
		if _, err := visit(rec.AttackPathsJSON); err != nil {
			return nil, err
		}
	} else if err := s.store.VisitLatestK8sAttackPaths(ctx, p.WorkspaceID, visit); err != nil {
		return nil, err
	}
	return map[string]any{"attack_paths": out}, nil
}

func (s *Server) listOCIImages(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Registry   string `json:"registry"`
		Repository string `json:"repository"`
		Digest     string `json:"digest"`
		Platform   string `json:"platform"`
		Query      string `json:"query"`
		Limit      int    `json:"limit"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	limit, err := toolLimit(args.Limit, 200)
	if err != nil {
		return nil, err
	}
	images, err := s.store.ListOCIScanMetadata(ctx, p.WorkspaceID, store.OCIScanFilter{
		Registry: strings.ToLower(args.Registry), Repository: args.Repository, Digest: args.Digest,
		Platform: args.Platform, Query: args.Query, Limit: limit,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"images": nonNilToolSlice(images)}, nil
}

func (s *Server) getOCIImageFindings(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		Digest   string `json:"digest"`
		ImageRef string `json:"image_ref"`
		Platform string `json:"platform"`
		Severity string `json:"severity"`
		Limit    int    `json:"limit"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	severity, err := optionalSeverity(args.Severity)
	if err != nil {
		return nil, err
	}
	limit, err := toolLimit(args.Limit, 200)
	if err != nil {
		return nil, err
	}
	args.Digest = strings.ToLower(strings.TrimSpace(args.Digest))
	args.ImageRef = strings.TrimSpace(args.ImageRef)
	args.Platform = strings.ToLower(strings.TrimSpace(args.Platform))
	var rec *store.OCIScanMetadata
	if args.ImageRef != "" {
		rec, err = s.store.GetOCIScanMetadataByRef(ctx, p.WorkspaceID, args.ImageRef, args.Digest, args.Platform)
	} else {
		if args.Digest == "" {
			return nil, errors.New("digest or image_ref is required")
		}
		rec, err = s.store.GetOCIScanMetadata(ctx, p.WorkspaceID, args.Digest, args.Platform)
	}
	if err != nil {
		return nil, err
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rec.ReportJSON, &report); err != nil {
		return nil, errors.New("invalid stored OCI report")
	}
	findings := make([]oci.ImageVulnerability, 0, limit)
	for _, v := range report.Vulnerabilities {
		if severity != "" && v.Severity != severity {
			continue
		}
		findings = append(findings, v)
		if len(findings) == limit {
			break
		}
	}
	containers := report.CorrelatedContainers
	if !auth.HostDetailProjectionFor(p).CanReadHost {
		containers = nil
	}
	return map[string]any{
		"metadata": rec, "image": report.Image, "summary": report.Summary, "vulnerabilities": findings,
		"vex_suppressed":        nonNilToolSlice(report.VEXSuppressed[:min(len(report.VEXSuppressed), limit)]),
		"correlated_containers": nonNilToolSlice(containers[:min(len(containers), limit)]),
		"warnings":              nonNilToolSlice(report.Warnings), "digest_verified": report.DigestVerified,
	}, nil
}
