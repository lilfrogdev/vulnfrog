package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	maxLivePages       = 20
	maxDetailResources = 250
)

var bucketNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)

func CollectLiveSnapshot(ctx context.Context, client *GCPClient) (*ProjectSnapshot, error) {
	return CollectLiveSnapshotForChecks(ctx, client, nil)
}

func CollectLiveSnapshotForChecks(ctx context.Context, client *GCPClient, checks []string) (*ProjectSnapshot, error) {
	if client == nil {
		return nil, fmt.Errorf("GCP client is required")
	}
	if client.airgap || client.Airgap() {
		return nil, fmt.Errorf("%w: live GCP collection refused", ErrAirgapBlocked)
	}
	enabled, err := parseChecks(checks)
	if err != nil {
		return nil, err
	}
	loc := client.effectiveLocation()
	if loc != "-" && !validLocation(loc) {
		return nil, fmt.Errorf("invalid GCP location")
	}
	pid := strings.TrimSpace(client.projectID)
	needProject := false
	for _, domain := range domainOrder {
		if enabled[domain] {
			needProject = true
			break
		}
	}
	if needProject {
		pid, err = client.ensureProjectID()
		if err != nil {
			return nil, err
		}
		if !validProjectID(pid) {
			return nil, fmt.Errorf("invalid GCP project_id")
		}
	}
	now := client.now().UTC()
	snapshot := &ProjectSnapshot{
		ProjectID:        pid,
		Location:         loc,
		CollectedAt:      &now,
		CollectionErrors: map[string]string{},
	}
	for _, domain := range domainOrder {
		if !enabled[domain] {
			continue
		}
		switch domain {
		case "iam":
			sec, err := collectLiveIAM(ctx, client, pid)
			if err != nil {
				snapshot.CollectionErrors[domain] = client.sanitize(err.Error())
			}
			if sec != nil {
				snapshot.IAM = sec
			}
		case "gcs":
			sec, err := collectLiveGCS(ctx, client, pid)
			if err != nil {
				snapshot.CollectionErrors[domain] = client.sanitize(err.Error())
			}
			if sec != nil {
				snapshot.GCS = sec
			}
		case "vpc_fw":
			sec, err := collectLiveVPCFW(ctx, client, pid)
			if err != nil {
				snapshot.CollectionErrors[domain] = client.sanitize(err.Error())
			}
			if sec != nil {
				snapshot.VPCFW = sec
			}
		case "kms":
			sec, err := collectLiveKMS(ctx, client, pid, client.effectiveKMSLocation())
			if err != nil {
				snapshot.CollectionErrors[domain] = client.sanitize(err.Error())
			}
			if sec != nil {
				snapshot.KMS = sec
			}
		case "gke_imds":
			sec, err := collectLiveGKEIMDS(ctx, client, pid, loc)
			if err != nil {
				snapshot.CollectionErrors[domain] = client.sanitize(err.Error())
			}
			if sec != nil {
				snapshot.GKEIMDS = sec
			}
		}
	}
	return snapshot, nil
}

func fetchAllPages(ctx context.Context, client *GCPClient, service, path string, baseQuery url.Values) ([][]byte, bool, error) {
	query := url.Values{}
	for k, vals := range baseQuery {
		query[k] = append([]string(nil), vals...)
	}
	var pages [][]byte
	pageToken := ""
	for page := 0; page < maxLivePages; page++ {
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		} else {
			query.Del("pageToken")
		}
		body, err := client.getAPI(ctx, service, path, query)
		if err != nil {
			return pages, false, err
		}
		pages = append(pages, body)
		next := ""
		var meta map[string]json.RawMessage
		if json.Unmarshal(body, &meta) == nil {
			decodeOptionalAny(meta, []string{"nextPageToken", "next_page_token"}, &next)
		}
		next = strings.TrimSpace(next)
		if next == "" {
			return pages, false, nil
		}
		pageToken = next
	}
	return pages, true, nil
}

func isAccessDeniedError(err error) bool {
	var apiErr *GCPAPIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusForbidden || apiErr.StatusCode == http.StatusUnauthorized
	}
	return false
}

func recordSectionError(status *SectionStatus, client *GCPClient, err error) {
	if err == nil || status == nil {
		return
	}
	msg := client.sanitize(err.Error())
	if status.Error == "" {
		status.Error = msg
	}
	if isAccessDeniedError(err) || looksDenied(msg) {
		status.AccessDenied = true
	}
}

func collectLiveIAM(ctx context.Context, client *GCPClient, projectID string) (*IAMSnapshot, error) {
	section := &IAMSnapshot{}
	policyBody, err := client.postGetIAMPolicy(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("get project IAM policy failed: %w", err)
	}
	var policy struct {
		Bindings []IAMBinding `json:"bindings"`
	}
	if err := json.Unmarshal(policyBody, &policy); err != nil {
		return nil, fmt.Errorf("parse project IAM policy failed")
	}
	section.Bindings = policy.Bindings

	saPath := "/v1/projects/" + projectID + "/serviceAccounts"
	pages, truncated, err := fetchAllPages(ctx, client, "iam", saPath, nil)
	if err != nil {
		return nil, fmt.Errorf("list service accounts failed: %w", err)
	}
	if truncated {
		section.Truncated = true
	}
	for _, page := range pages {
		var list map[string]json.RawMessage
		if err := json.Unmarshal(page, &list); err != nil {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("invalid service accounts response"))
			continue
		}
		var rawAccounts json.RawMessage
		if v, ok := firstRaw(list, "accounts", "serviceAccounts", "items"); ok {
			rawAccounts = v
		}
		if len(rawAccounts) > 0 {
			var sas []ServiceAccount
			if err := json.Unmarshal(rawAccounts, &sas); err == nil {
				section.ServiceAccounts = append(section.ServiceAccounts, sas...)
			}
		}
	}

	saCount := len(section.ServiceAccounts)
	if saCount > maxDetailResources {
		section.ServiceAccounts = section.ServiceAccounts[:maxDetailResources]
		section.Truncated = true
	}
	for i := range section.ServiceAccounts {
		sa := &section.ServiceAccounts[i]
		selector := strings.TrimSpace(sa.Email)
		if selector == "" {
			selector = strings.TrimSpace(sa.UniqueID)
		}
		if selector == "" {
			continue
		}
		if !validPathSegment(selector) {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("service account identifier is invalid"))
			continue
		}
		keys, keysTruncated, keysErr := collectLiveSAKeys(ctx, client, projectID, selector)
		sa.Keys = keys
		if keysTruncated {
			section.Truncated = true
		}
		if keysErr != nil {
			recordSectionError(&section.SectionStatus, client, keysErr)
		}
	}
	return section, nil
}

func collectLiveSAKeys(ctx context.Context, client *GCPClient, projectID, selector string) ([]ServiceAccountKey, bool, error) {
	basePath := "/v1/projects/" + projectID + "/serviceAccounts/" + selector + "/keys"
	query := url.Values{}
	var all []ServiceAccountKey
	pageToken := ""
	for page := 0; page < maxLivePages; page++ {
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		} else {
			query.Del("pageToken")
		}
		body, err := client.getAPI(ctx, "iam", basePath, query)
		if err != nil {
			return all, false, fmt.Errorf("list service account keys failed: %w", err)
		}
		var list struct {
			Keys          []ServiceAccountKey `json:"keys"`
			NextPageToken string              `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return all, false, fmt.Errorf("parse service account keys failed")
		}
		all = append(all, list.Keys...)
		next := strings.TrimSpace(list.NextPageToken)
		if next == "" {
			return all, false, nil
		}
		pageToken = next
	}
	return all, true, nil
}

func collectLiveGCS(ctx context.Context, client *GCPClient, projectID string) (*GCSSnapshot, error) {
	section := &GCSSnapshot{}
	query := url.Values{"project": {projectID}}
	pages, truncated, err := fetchAllPages(ctx, client, "storage", "/storage/v1/b", query)
	if err != nil {
		return nil, fmt.Errorf("list GCS buckets failed: %w", err)
	}
	if truncated {
		section.Truncated = true
	}
	for _, page := range pages {
		var list struct {
			Items []GCSBucket `json:"items"`
		}
		if err := json.Unmarshal(page, &list); err != nil {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("parse GCS buckets response failed"))
			continue
		}
		section.Buckets = append(section.Buckets, list.Items...)
	}
	if len(section.Buckets) > maxDetailResources {
		section.Buckets = section.Buckets[:maxDetailResources]
		section.Truncated = true
	}
	for i := range section.Buckets {
		b := &section.Buckets[i]
		name := strings.TrimSpace(b.Name)
		if !validBucketName(name) {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("bucket name is invalid"))
			continue
		}
		policyBody, iamErr := client.getAPI(ctx, "storage", "/storage/v1/b/"+name+"/iam", nil)
		if iamErr != nil {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("get bucket IAM failed: %w", iamErr))
		} else {
			var pol struct {
				Bindings []IAMBinding `json:"bindings"`
			}
			if json.Unmarshal(policyBody, &pol) == nil {
				b.Bindings = pol.Bindings
			}
		}
		if !b.UniformBucketLevelAccess {
			aclBody, aclErr := client.getAPI(ctx, "storage", "/storage/v1/b/"+name+"/acl", nil)
			if aclErr != nil {
				recordSectionError(&section.SectionStatus, client, fmt.Errorf("get bucket ACL failed: %w", aclErr))
			} else {
				var aclResp struct {
					Items []struct {
						Entity string `json:"entity"`
					} `json:"items"`
				}
				if json.Unmarshal(aclBody, &aclResp) == nil {
					for _, entry := range aclResp.Items {
						if isPublicPrincipal(entry.Entity) {
							b.PublicACL = true
						}
					}
				}
			}
		}
	}
	return section, nil
}

func validBucketName(name string) bool {
	if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	return bucketNamePattern.MatchString(name)
}

func collectLiveVPCFW(ctx context.Context, client *GCPClient, projectID string) (*VPCFWSnapshot, error) {
	section := &VPCFWSnapshot{}
	path := "/compute/v1/projects/" + projectID + "/global/firewalls"
	pages, truncated, err := fetchAllPages(ctx, client, "compute", path, nil)
	if err != nil {
		return nil, fmt.Errorf("list firewall rules failed: %w", err)
	}
	if truncated {
		section.Truncated = true
	}
	for _, page := range pages {
		var list struct {
			Items []FirewallRule `json:"items"`
		}
		if err := json.Unmarshal(page, &list); err != nil {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("parse firewall rules failed"))
			continue
		}
		section.FirewallRules = append(section.FirewallRules, list.Items...)
	}
	return section, nil
}

func collectLiveKMS(ctx context.Context, client *GCPClient, projectID, location string) (*KMSSnapshot, error) {
	section := &KMSSnapshot{}
	ringsPath := "/v1/projects/" + projectID + "/locations/" + location + "/keyRings"
	ringPages, ringsTruncated, err := fetchAllPages(ctx, client, "kms", ringsPath, nil)
	if err != nil {
		return nil, fmt.Errorf("list KMS key rings failed: %w", err)
	}
	if ringsTruncated {
		section.Truncated = true
	}
	type ringRef struct {
		loc  string
		name string
	}
	var rings []ringRef
	seenRing := map[string]bool{}
	for _, page := range ringPages {
		var rawList map[string]json.RawMessage
		if json.Unmarshal(page, &rawList) != nil {
			continue
		}
		var itemsRaw json.RawMessage
		if v, ok := firstRaw(rawList, "keyRings", "key_rings", "items"); ok {
			itemsRaw = v
		}
		var items []struct {
			Name string `json:"name"`
		}
		if len(itemsRaw) > 0 {
			_ = json.Unmarshal(itemsRaw, &items)
		}
		for _, item := range items {
			loc, ring, ok := parseKeyRingName(item.Name)
			if !ok {
				continue
			}
			key := loc + "/" + ring
			if !seenRing[key] {
				seenRing[key] = true
				rings = append(rings, ringRef{loc: loc, name: ring})
			}
		}
	}
	if len(rings) > maxDetailResources {
		rings = rings[:maxDetailResources]
		section.Truncated = true
	}
	keyCount := 0
	for _, ref := range rings {
		keysPath := "/v1/projects/" + projectID + "/locations/" + ref.loc + "/keyRings/" + ref.name + "/cryptoKeys"
		keyPages, keysTruncated, err := fetchAllPages(ctx, client, "kms", keysPath, nil)
		if err != nil {
			recordSectionError(&section.SectionStatus, client, fmt.Errorf("list KMS crypto keys failed: %w", err))
			continue
		}
		if keysTruncated {
			section.Truncated = true
		}
		for _, page := range keyPages {
			var rawList map[string]json.RawMessage
			if json.Unmarshal(page, &rawList) != nil {
				continue
			}
			var itemsRaw json.RawMessage
			if v, ok := firstRaw(rawList, "cryptoKeys", "crypto_keys", "keys", "items"); ok {
				itemsRaw = v
			}
			var keys []KMSKey
			if len(itemsRaw) > 0 {
				if json.Unmarshal(itemsRaw, &keys) != nil {
					continue
				}
			}
			for i := range keys {
				if keyCount >= maxDetailResources {
					section.Truncated = true
					break
				}
				keyCount++
				km := &keys[i]
				iamPath, pathErr := validateKMSResourcePath(km.Name)
				if pathErr != nil {
					recordSectionError(&section.SectionStatus, client, pathErr)
					section.Keys = append(section.Keys, *km)
					continue
				}
				polBody, polErr := client.getAPI(ctx, "kms", iamPath, nil)
				if polErr != nil {
					recordSectionError(&section.SectionStatus, client, fmt.Errorf("get KMS IAM policy failed: %w", polErr))
				} else {
					var pol struct {
						Bindings []IAMBinding `json:"bindings"`
					}
					if json.Unmarshal(polBody, &pol) == nil {
						km.Bindings = pol.Bindings
					}
				}
				section.Keys = append(section.Keys, *km)
			}
		}
	}
	return section, nil
}

func parseKeyRingName(name string) (string, string, bool) {
	parts := strings.Split(strings.TrimSpace(name), "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "keyRings" {
		return "", "", false
	}
	loc := parts[3]
	ring := parts[5]
	if !validLocation(loc) || loc == "-" || !validPathSegment(ring) {
		return "", "", false
	}
	return loc, ring, true
}

func collectLiveGKEIMDS(ctx context.Context, client *GCPClient, projectID, location string) (*GKEIMDSSnapshot, error) {
	section := &GKEIMDSSnapshot{}
	clusterPath := "/v1/projects/" + projectID + "/locations/" + location + "/clusters"
	clusterPages, clustersTruncated, clusterErr := fetchAllPages(ctx, client, "container", clusterPath, nil)
	if clusterErr != nil {
		recordSectionError(&section.SectionStatus, client, fmt.Errorf("list GKE clusters failed: %w", clusterErr))
	} else {
		if clustersTruncated {
			section.Truncated = true
		}
		for _, page := range clusterPages {
			var list struct {
				Clusters []GKECluster `json:"clusters"`
				Items    []GKECluster `json:"items"`
			}
			if json.Unmarshal(page, &list) == nil {
				if len(list.Clusters) > 0 {
					section.Clusters = append(section.Clusters, list.Clusters...)
				} else if len(list.Items) > 0 {
					section.Clusters = append(section.Clusters, list.Items...)
				}
			}
		}
	}

	instPath := "/compute/v1/projects/" + projectID + "/aggregated/instances"
	instPages, instTruncated, instErr := fetchAllPages(ctx, client, "compute", instPath, nil)
	if instErr != nil {
		recordSectionError(&section.SectionStatus, client, fmt.Errorf("list compute instances failed: %w", instErr))
	} else {
		if instTruncated {
			section.Truncated = true
		}
		for _, page := range instPages {
			var envelope struct {
				Items json.RawMessage `json:"items"`
			}
			if json.Unmarshal(page, &envelope) == nil && len(envelope.Items) > 0 {
				section.Instances = append(section.Instances, decodeInstanceItems(envelope.Items)...)
			}
		}
	}
	return section, nil
}

func decodeInstanceItems(raw json.RawMessage) []ComputeInstance {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var out []ComputeInstance
	if trimmed[0] == '[' {
		var list []ComputeInstance
		if json.Unmarshal(trimmed, &list) == nil {
			return list
		}
		return nil
	}
	var byScope map[string]json.RawMessage
	if json.Unmarshal(trimmed, &byScope) != nil {
		return nil
	}
	scopes := make([]string, 0, len(byScope))
	for scope := range byScope {
		scopes = append(scopes, scope)
	}
	sortStrings(scopes)
	for _, scope := range scopes {
		var scopeList struct {
			Instances []ComputeInstance `json:"instances"`
		}
		if json.Unmarshal(byScope[scope], &scopeList) == nil {
			out = append(out, scopeList.Instances...)
		}
	}
	return out
}
