package ocsf

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	OCSFVersion                  = "1.3.0"
	CategoryUIDFindings          = 2
	CategoryNameFindings         = "Findings"
	ClassUIDSecurityFinding      = 2001
	ClassUIDVulnerabilityFinding = 2002
	ClassUIDComplianceFinding    = 2003
	ClassUIDDetectionFinding     = 2004
	ClassUIDIncidentFinding      = 2005
	MaxEventBytes                = 256 * 1024
	defaultProductName           = "Vulnfrog"
)

const (
	severityIDUnknown       = 0
	severityIDInformational = 1
	severityIDLow           = 2
	severityIDMedium        = 3
	severityIDHigh          = 4
	severityIDCritical      = 5
	severityIDFatal         = 6
)

const (
	statusIDUnknown = 0
	statusIDSuccess = 1
	statusIDFailure = 2
	statusIDOther   = 3
)

const (
	findingStatusIDUnknown    = 0
	findingStatusIDNew        = 1
	findingStatusIDInProgress = 2
	findingStatusIDSuppressed = 3
	findingStatusIDResolved   = 4
	findingStatusIDOther      = 99
)

const (
	complianceStatusUnknown = 0
	complianceStatusPass    = 1
	complianceStatusWarning = 2
	complianceStatusFail    = 3
)

const (
	stateIDNew             = 1
	stateIDInProgress      = 2
	stateIDSuppressed      = 3
	stateIDResolved        = 4
	incidentStatusNew      = 1
	incidentStatusInProg   = 2
	incidentStatusHold     = 3
	incidentStatusResolved = 4
	incidentStatusClosed   = 5
)

const (
	analyticTypeRule = 1
	deviceTypeServer = 1
	activityCreate   = 1
	fileTypeRegular  = 1
)

var (
	cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

	severityNames = map[int]string{
		severityIDUnknown:       "Unknown",
		severityIDInformational: "Informational",
		severityIDLow:           "Low",
		severityIDMedium:        "Medium",
		severityIDHigh:          "High",
		severityIDCritical:      "Critical",
		severityIDFatal:         "Fatal",
	}

	baseStatusNames = map[int]string{
		statusIDUnknown: "Unknown",
		statusIDSuccess: "Success",
		statusIDFailure: "Failure",
		statusIDOther:   "Other",
	}

	findingStatusNames = map[int]string{
		findingStatusIDUnknown:    "Unknown",
		findingStatusIDNew:        "New",
		findingStatusIDInProgress: "In Progress",
		findingStatusIDSuppressed: "Suppressed",
		findingStatusIDResolved:   "Resolved",
		findingStatusIDOther:      "Other",
	}

	stateNames = map[int]string{
		stateIDNew:        "New",
		stateIDInProgress: "In Progress",
		stateIDSuppressed: "Suppressed",
		stateIDResolved:   "Resolved",
	}

	incidentStatusNames = map[int]string{
		incidentStatusNew:      "New",
		incidentStatusInProg:   "In Progress",
		incidentStatusHold:     "On Hold",
		incidentStatusResolved: "Resolved",
		incidentStatusClosed:   "Closed",
	}

	priorityNames = map[int]string{
		1: "Low",
		2: "Medium",
		3: "High",
		4: "Critical",
		5: "Other",
	}

	classNames = map[int]string{
		ClassUIDSecurityFinding:      "Security Finding",
		ClassUIDVulnerabilityFinding: "Vulnerability Finding",
		ClassUIDComplianceFinding:    "Compliance Finding",
		ClassUIDDetectionFinding:     "Detection Finding",
		ClassUIDIncidentFinding:      "Incident Finding",
	}
)

type Event struct {
	Metadata        Metadata        `json:"metadata"`
	Time            int64           `json:"time"`
	CategoryUID     int             `json:"category_uid"`
	CategoryName    string          `json:"category_name,omitempty"`
	ClassUID        int             `json:"class_uid"`
	ClassName       string          `json:"class_name,omitempty"`
	ActivityID      int             `json:"activity_id"`
	ActivityName    string          `json:"activity_name,omitempty"`
	TypeUID         int64           `json:"type_uid"`
	SeverityID      int             `json:"severity_id"`
	Severity        string          `json:"severity"`
	StatusID        int             `json:"status_id"`
	Status          string          `json:"status"`
	Finding         *Finding        `json:"finding,omitempty"`
	FindingInfo     *FindingInfo    `json:"finding_info,omitempty"`
	FindingInfoList []FindingInfo   `json:"finding_info_list,omitempty"`
	StateID         int             `json:"state_id,omitempty"`
	State           string          `json:"state,omitempty"`
	Resources       []Resource      `json:"resources,omitempty"`
	Compliance      *Compliance     `json:"compliance,omitempty"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	Evidences       []Evidence      `json:"evidences,omitempty"`
	Device          *Device         `json:"device,omitempty"`
	PriorityID      int             `json:"priority_id,omitempty"`
	Priority        string          `json:"priority,omitempty"`
	Assignee        *Entity         `json:"assignee,omitempty"`
	AssigneeGroup   *Entity         `json:"assignee_group,omitempty"`
	Unmapped        map[string]any  `json:"unmapped,omitempty"`
	Message         string          `json:"message,omitempty"`
}

type Metadata struct {
	Version    string  `json:"version"`
	Product    Product `json:"product"`
	LoggedTime int64   `json:"logged_time,omitempty"`
}

type Product struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

type Finding struct {
	UID           string   `json:"uid"`
	Title         string   `json:"title"`
	Desc          string   `json:"desc"`
	Types         []string `json:"types"`
	CreatedTime   int64    `json:"created_time"`
	ModifiedTime  int64    `json:"modified_time"`
	FirstSeenTime int64    `json:"first_seen_time,omitempty"`
	LastSeenTime  int64    `json:"last_seen_time,omitempty"`
	ProductUID    string   `json:"product_uid,omitempty"`
	SrcURL        string   `json:"src_url,omitempty"`
}

type FindingInfo struct {
	UID           string    `json:"uid"`
	Title         string    `json:"title"`
	Desc          string    `json:"desc,omitempty"`
	Types         []string  `json:"types,omitempty"`
	CreatedTime   int64     `json:"created_time,omitempty"`
	ModifiedTime  int64     `json:"modified_time,omitempty"`
	FirstSeenTime int64     `json:"first_seen_time,omitempty"`
	LastSeenTime  int64     `json:"last_seen_time,omitempty"`
	ProductUID    string    `json:"product_uid,omitempty"`
	Analytic      *Analytic `json:"analytic,omitempty"`
	Attacks       []Attack  `json:"attacks,omitempty"`
	SrcURL        string    `json:"src_url,omitempty"`
}

type Analytic struct {
	UID     string `json:"uid"`
	Name    string `json:"name"`
	TypeID  int    `json:"type_id"`
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

type Technique struct {
	UID  string `json:"uid,omitempty"`
	Name string `json:"name,omitempty"`
}

type Attack struct {
	Technique *Technique `json:"technique,omitempty"`
	Tactic    string     `json:"tactic,omitempty"`
	TacticID  string     `json:"tactic_id,omitempty"`
}

type Package struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Architecture   string `json:"architecture,omitempty"`
	PackageManager string `json:"package_manager,omitempty"`
}

type CVE struct {
	UID string `json:"uid"`
}

type Remediation struct {
	Desc       string   `json:"desc,omitempty"`
	References []string `json:"references,omitempty"`
}

type Vulnerability struct {
	CVE                *CVE         `json:"cve,omitempty"`
	Title              string       `json:"title,omitempty"`
	Desc               string       `json:"desc,omitempty"`
	Severity           string       `json:"severity,omitempty"`
	IsExploitAvailable bool         `json:"is_exploit_available"`
	IsFixAvailable     bool         `json:"is_fix_available,omitempty"`
	Remediation        *Remediation `json:"remediation,omitempty"`
	AffectedPackages   []Package    `json:"affected_packages,omitempty"`
}

type Compliance struct {
	Standards    []string `json:"standards"`
	Control      string   `json:"control"`
	StatusID     int      `json:"status_id"`
	Status       string   `json:"status"`
	StatusDetail string   `json:"status_detail,omitempty"`
}

type Resource struct {
	UID      string `json:"uid"`
	Name     string `json:"name,omitempty"`
	Type     string `json:"type"`
	Hostname string `json:"hostname,omitempty"`
	Details  string `json:"details,omitempty"`
}

type Process struct {
	Name    string `json:"name,omitempty"`
	CmdLine string `json:"cmd_line,omitempty"`
	PID     int    `json:"pid,omitempty"`
	File    *File  `json:"file,omitempty"`
}

type File struct {
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	TypeID int    `json:"type_id"`
}

type NetworkEndpoint struct {
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type Container struct {
	UID  string `json:"uid,omitempty"`
	Name string `json:"name,omitempty"`
}

type Evidence struct {
	Process     *Process         `json:"process,omitempty"`
	File        *File            `json:"file,omitempty"`
	SrcEndpoint *NetworkEndpoint `json:"src_endpoint,omitempty"`
	DstEndpoint *NetworkEndpoint `json:"dst_endpoint,omitempty"`
	Container   *Container       `json:"container,omitempty"`
	Data        map[string]any   `json:"data,omitempty"`
}

type Device struct {
	UID      string `json:"uid"`
	Hostname string `json:"hostname,omitempty"`
	Name     string `json:"name,omitempty"`
	TypeID   int    `json:"type_id"`
	Type     string `json:"type"`
}

type Entity struct {
	UID   string `json:"uid,omitempty"`
	Name  string `json:"name,omitempty"`
	Type  string `json:"type,omitempty"`
	Email string `json:"email_addr,omitempty"`
}

func nowMillis(now time.Time) int64 {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return now.UTC().UnixMilli()
}

func timeMillisOr(ts time.Time, fallback int64) int64 {
	if ts.IsZero() {
		return fallback
	}
	return ts.UTC().UnixMilli()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func newEvent(classUID int, severityID int, severity string, timeMs int64, workspaceID string) Event {
	name := classNames[classUID]
	statusID, status := statusIDSuccess, baseStatusNames[statusIDSuccess]
	switch classUID {
	case ClassUIDVulnerabilityFinding, ClassUIDComplianceFinding, ClassUIDDetectionFinding:
		statusID, status = findingStatusIDNew, findingStatusNames[findingStatusIDNew]
	}
	ev := Event{
		Metadata: Metadata{
			Version: OCSFVersion,
			Product: Product{
				Name:       defaultProductName,
				VendorName: "Vulnfrog",
				Version:    firstNonEmpty(version.Version, "0.0.0"),
			},
			LoggedTime: timeMs,
		},
		Time:         timeMs,
		CategoryUID:  CategoryUIDFindings,
		CategoryName: CategoryNameFindings,
		ClassUID:     classUID,
		ClassName:    name,
		ActivityID:   activityCreate,
		ActivityName: "Create",
		TypeUID:      int64(classUID*100 + activityCreate),
		SeverityID:   severityID,
		Severity:     severity,
		StatusID:     statusID,
		Status:       status,
	}
	if workspaceID != "" {
		if ev.Unmapped == nil {
			ev.Unmapped = map[string]any{}
		}
		ev.Unmapped["workspace_id"] = workspaceID
	}
	return ev
}

func severityFromModels(sev models.Severity) (int, string) {
	switch sev {
	case models.SeverityInfo:
		return severityIDInformational, severityNames[severityIDInformational]
	case models.SeverityLow:
		return severityIDLow, severityNames[severityIDLow]
	case models.SeverityMedium:
		return severityIDMedium, severityNames[severityIDMedium]
	case models.SeverityHigh:
		return severityIDHigh, severityNames[severityIDHigh]
	case models.SeverityCritical:
		return severityIDCritical, severityNames[severityIDCritical]
	default:
		return severityIDUnknown, severityNames[severityIDUnknown]
	}
}

func findingStatusFromModel(status models.FindingStatus, suppressed bool) (int, string) {
	switch status {
	case models.FindingStatusSuppressed:
		return findingStatusIDSuppressed, findingStatusNames[findingStatusIDSuppressed]
	case models.FindingStatusResolved:
		return findingStatusIDResolved, findingStatusNames[findingStatusIDResolved]
	default:
		if suppressed {
			return findingStatusIDSuppressed, findingStatusNames[findingStatusIDSuppressed]
		}
		return findingStatusIDNew, findingStatusNames[findingStatusIDNew]
	}
}

func stateFromFindingStatus(status models.FindingStatus, suppressed bool) (int, string) {
	switch status {
	case models.FindingStatusSuppressed:
		return stateIDSuppressed, stateNames[stateIDSuppressed]
	case models.FindingStatusResolved:
		return stateIDResolved, stateNames[stateIDResolved]
	case models.FindingStatusOpen:
		if suppressed {
			return stateIDSuppressed, stateNames[stateIDSuppressed]
		}
		return stateIDNew, stateNames[stateIDNew]
	default:
		if suppressed {
			return stateIDSuppressed, stateNames[stateIDSuppressed]
		}
		return stateIDNew, stateNames[stateIDNew]
	}
}

func complianceStatus(raw string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pass":
		return complianceStatusPass, "Pass"
	case "fail":
		return complianceStatusFail, "Fail"
	case "warning", "warn", "manual_review":
		return complianceStatusWarning, "Warning"
	case "not_applicable":
		return complianceStatusUnknown, "Not Applicable"
	default:
		return complianceStatusUnknown, "Unknown"
	}
}

func complianceStatusForFinding(status models.FindingStatus) (int, string) {
	switch status {
	case models.FindingStatusResolved:
		return complianceStatusPass, "Pass"
	case models.FindingStatusSuppressed:
		return complianceStatusWarning, "Warning"
	default:
		return complianceStatusFail, "Fail"
	}
}

func findingStateForCompliance(status models.FindingStatus) string {
	switch status {
	case models.FindingStatusResolved:
		return "Resolved"
	case models.FindingStatusSuppressed:
		return "Suppressed"
	default:
		return "Open"
	}
}

func setUnmapped(ev *Event, key string, value any) {
	if ev.Unmapped == nil {
		ev.Unmapped = map[string]any{}
	}
	ev.Unmapped[key] = value
}

func sortedUnique(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func evidenceStrings(evidence map[string]any, keys ...string) []string {
	var out []string
	for _, key := range keys {
		raw, ok := evidence[key]
		if !ok {
			continue
		}
		switch typed := raw.(type) {
		case string:
			out = append(out, typed)
		case []string:
			out = append(out, typed...)
		case []any:
			for _, item := range typed {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func evidenceString(evidence map[string]any, key string) string {
	if evidence == nil {
		return ""
	}
	if s, ok := evidence[key].(string); ok {
		return s
	}
	return ""
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	b, _ := evidence[key].(bool)
	return b
}

func advisoryFixAvailability(evidence map[string]any) (map[string]bool, bool) {
	if evidence == nil {
		return nil, false
	}
	raw, exists := evidence["advisory_fixes"]
	if !exists || raw == nil {
		return nil, false
	}
	out := make(map[string]bool)
	record := func(id, fixed string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" && strings.TrimSpace(fixed) != "" {
			out[id] = true
		}
	}
	switch typed := raw.(type) {
	case []models.PackageFixRequirement:
		for _, fx := range typed {
			record(fx.AdvisoryID, fx.RequiredFixedVersion)
		}
		return out, true
	case []map[string]any:
		for _, m := range typed {
			id := firstNonEmpty(evidenceString(m, "advisory_id"), evidenceString(m, "cve_id"), evidenceString(m, "id"))
			fixed := firstNonEmpty(evidenceString(m, "required_fixed_version"), evidenceString(m, "fixed_version"), evidenceString(m, "fix_version"))
			record(id, fixed)
		}
		return out, true
	case []any:
		for _, item := range typed {
			m, ok := item.(map[string]any)
			if !ok || m == nil {
				continue
			}
			id := firstNonEmpty(evidenceString(m, "advisory_id"), evidenceString(m, "cve_id"), evidenceString(m, "id"))
			fixed := firstNonEmpty(evidenceString(m, "required_fixed_version"), evidenceString(m, "fixed_version"), evidenceString(m, "fix_version"))
			record(id, fixed)
		}
		return out, true
	}
	return nil, false
}

func collectIdentifiers(f models.Finding) ([]string, []string) {
	candidates := make([]string, 0, len(f.CVEIDs)+4)
	candidates = append(candidates, f.CVEIDs...)
	candidates = append(candidates, evidenceStrings(f.Evidence, "vulnerabilities", "advisory_ids", "advisories")...)
	cveSet := map[string]struct{}{}
	advisorySet := map[string]struct{}{}
	for _, raw := range candidates {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		if cvePattern.MatchString(id) {
			cveSet[id] = struct{}{}
			continue
		}
		advisorySet[id] = struct{}{}
	}
	cves := make([]string, 0, len(cveSet))
	for id := range cveSet {
		cves = append(cves, id)
	}
	sort.Strings(cves)
	advisories := make([]string, 0, len(advisorySet))
	for id := range advisorySet {
		advisories = append(advisories, id)
	}
	sort.Strings(advisories)
	if len(advisories) == 0 {
		advisories = nil
	}
	return cves, advisories
}

func findingPackages(f models.Finding) []Package {
	name := firstNonEmpty(evidenceString(f.Evidence, "package"), evidenceString(f.Evidence, "package_name"), f.Service)
	version := evidenceString(f.Evidence, "version")
	if version == "" {
		version = evidenceString(f.Evidence, "package_version")
	}
	ecosystem := evidenceString(f.Evidence, "ecosystem")
	arch := firstNonEmpty(evidenceString(f.Evidence, "arch"), evidenceString(f.Evidence, "architecture"))
	manager := evidenceString(f.Evidence, "manager")
	if name == "" && version == "" && ecosystem == "" && arch == "" {
		return nil
	}
	if strings.TrimSpace(name) == "" {
		name = "unknown"
	}
	if strings.TrimSpace(version) == "" {
		version = "unknown"
	}
	pkg := Package{
		Name:           name,
		Version:        version,
		Architecture:   arch,
		PackageManager: manager,
	}
	if pkg.PackageManager == "" {
		pkg.PackageManager = ecosystem
	}
	return []Package{pkg}
}

func findingTitle(f models.Finding) string {
	return firstNonEmpty(f.Title, f.Description, f.RuleID, "Security finding")
}

func findingDesc(f models.Finding) string {
	return firstNonEmpty(f.Description, f.Title, f.RuleID, "Security finding")
}

func findingUID(f models.Finding) string {
	return firstNonEmpty(f.ID, f.Fingerprint, f.RuleID, "unknown-finding")
}

func findingTypes(f models.Finding) []string {
	types := []string{}
	if cat := strings.TrimSpace(string(f.Category)); cat != "" {
		types = append(types, cat)
	}
	if len(types) == 0 {
		types = append(types, "finding")
	}
	return sortedUnique(types)
}

func findingResource(f models.Finding, workspaceID string) []Resource {
	uid := firstNonEmpty(f.HostID, workspaceID, "workspace")
	name := firstNonEmpty(f.Hostname, f.HostID, uid)
	resType := "host"
	if f.HostID == "" {
		resType = "workspace"
	}
	return []Resource{{UID: uid, Name: name, Type: resType, Hostname: f.Hostname}}
}

func findingCompliance(f models.Finding) *Compliance {
	standards := sortedUnique(f.Controls)
	if len(standards) == 0 {
		standards = []string{firstNonEmpty(string(f.Category), defaultProductName)}
	}
	statusID, status := complianceStatusForFinding(f.Status)
	return &Compliance{
		Standards:    standards,
		Control:      firstNonEmpty(f.RuleID, string(f.Category), "finding"),
		StatusID:     statusID,
		Status:       status,
		StatusDetail: fmt.Sprintf("finding status=%s state=%s", firstNonEmpty(string(f.Status), "open"), findingStateForCompliance(f.Status)),
	}
}

func findingTimes(f models.Finding, now time.Time) (created int64, modified int64, first int64, last int64) {
	nowMs := nowMillis(now)
	created = timeMillisOr(f.FirstSeenAt, nowMs)
	last = timeMillisOr(f.LastSeenAt, created)
	modified = last
	if f.ResolvedAt != nil && !f.ResolvedAt.IsZero() && f.ResolvedAt.UTC().UnixMilli() > modified {
		modified = f.ResolvedAt.UTC().UnixMilli()
	}
	first = created
	return
}

func MapFinding(f models.Finding, workspaceID string, now time.Time) Event {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sevID, sevName := severityFromModels(f.Severity)
	created, modified, first, last := findingTimes(f, now)
	cves, advisories := collectIdentifiers(f)
	pkgs := findingPackages(f)
	ev := newEvent(ClassUIDSecurityFinding, sevID, sevName, now.UnixMilli(), workspaceID)
	if len(cves) > 0 {
		ev.ClassUID = ClassUIDVulnerabilityFinding
		ev.ClassName = classNames[ClassUIDVulnerabilityFinding]
		ev.TypeUID = int64(ClassUIDVulnerabilityFinding*100 + activityCreate)
		ev.FindingInfo = &FindingInfo{
			UID:           findingUID(f),
			Title:         findingTitle(f),
			Desc:          findingDesc(f),
			Types:         findingTypes(f),
			CreatedTime:   created,
			ModifiedTime:  modified,
			FirstSeenTime: first,
			LastSeenTime:  last,
		}
		vulns := make([]Vulnerability, 0, len(cves))
		fixAvailable := evidenceBool(f.Evidence, "fix_available")
		perAdvisoryFix, hasPerAdvisoryFix := advisoryFixAvailability(f.Evidence)
		remediation := firstNonEmpty(f.Remediation, f.RemediationCmd)
		ev.StatusID, ev.Status = findingStatusFromModel(f.Status, f.Suppression != nil)
		for _, id := range cves {
			var remediationObj *Remediation
			if strings.TrimSpace(remediation) != "" {
				remediationObj = &Remediation{Desc: remediation}
			}
			cveFixAvail := fixAvailable
			if hasPerAdvisoryFix {
				cveFixAvail = perAdvisoryFix[strings.ToUpper(strings.TrimSpace(id))]
			}
			vulns = append(vulns, Vulnerability{
				CVE:                &CVE{UID: id},
				Title:              id,
				Desc:               findingDesc(f),
				Severity:           sevName,
				IsExploitAvailable: f.KEV,
				IsFixAvailable:     cveFixAvail,
				Remediation:        remediationObj,
				AffectedPackages:   pkgs,
			})
		}
		ev.Vulnerabilities = vulns
		ev.Resources = findingResource(f, workspaceID)
	} else {
		ev.ClassUID = ClassUIDSecurityFinding
		ev.ClassName = classNames[ClassUIDSecurityFinding]
		ev.TypeUID = int64(ClassUIDSecurityFinding*100 + activityCreate)
		title := findingTitle(f)
		ev.Finding = &Finding{
			UID:           findingUID(f),
			Title:         title,
			Desc:          findingDesc(f),
			Types:         findingTypes(f),
			CreatedTime:   created,
			ModifiedTime:  modified,
			FirstSeenTime: first,
			LastSeenTime:  last,
		}
		ev.StateID, ev.State = stateFromFindingStatus(f.Status, f.Suppression != nil)
		ev.Resources = findingResource(f, workspaceID)
		ev.Compliance = findingCompliance(f)
	}
	if len(advisories) > 0 {
		setUnmapped(&ev, "advisory_ids", advisories)
	}
	setUnmapped(&ev, "fingerprint", f.Fingerprint)
	setUnmapped(&ev, "rule_id", f.RuleID)
	setUnmapped(&ev, "host_id", f.HostID)
	setUnmapped(&ev, "hostname", f.Hostname)
	setUnmapped(&ev, "category", string(f.Category))
	setUnmapped(&ev, "finding_status", string(f.Status))
	setUnmapped(&ev, "kev", f.KEV)
	if f.RemediationCmd != "" {
		setUnmapped(&ev, "remediation_cmd", f.RemediationCmd)
	}
	if len(f.ToxicFactors) > 0 {
		setUnmapped(&ev, "toxic_factors", sortedUnique(f.ToxicFactors))
	}
	if len(f.Evidence) > 0 {
		setUnmapped(&ev, "evidence", f.Evidence)
	}
	scrubEvent(&ev)
	return ev
}

func MapRuntimeEvent(re models.RuntimeEvent, workspaceID string) Event {
	ts := re.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsMs := ts.UnixMilli()
	sevID, sevName := severityFromModels(re.Severity)
	ev := newEvent(ClassUIDDetectionFinding, sevID, sevName, tsMs, workspaceID)
	uid := firstNonEmpty(re.ID, re.RuleID, re.RuleTitle, "runtime-event")
	title := firstNonEmpty(re.RuleTitle, re.RuleID, re.Kind, "Runtime detection")
	kind := firstNonEmpty(re.Kind, "runtime")
	desc := fmt.Sprintf("Runtime %s detection from process %s", kind, firstNonEmpty(re.Comm, "unknown"))
	types := sortedUnique([]string{"runtime", kind})
	if len(types) == 0 {
		types = []string{"runtime"}
	}
	analyticUID := firstNonEmpty(re.RuleID, re.ID, uid)
	analyticName := firstNonEmpty(re.RuleTitle, re.RuleID, re.Comm, "runtime-analytic")
	ev.FindingInfo = &FindingInfo{
		UID:           uid,
		Title:         title,
		Desc:          desc,
		Types:         types,
		CreatedTime:   tsMs,
		ModifiedTime:  tsMs,
		FirstSeenTime: tsMs,
		LastSeenTime:  tsMs,
		Analytic: &Analytic{
			UID:    analyticUID,
			Name:   analyticName,
			TypeID: analyticTypeRule,
			Type:   "Rule",
		},
	}
	if technique := strings.TrimSpace(re.MITRETechnique); technique != "" {
		ev.FindingInfo.Attacks = []Attack{{
			Technique: &Technique{UID: technique, Name: technique},
		}}
	}
	proc := &Process{
		Name:    firstNonEmpty(re.Comm, "unknown"),
		CmdLine: re.Args,
		PID:     int(re.PID),
	}
	if re.Exe != "" {
		proc.File = &File{TypeID: fileTypeRegular, Path: re.Exe, Name: path.Base(strings.ReplaceAll(re.Exe, "\\", "/"))}
	}
	evidence := Evidence{
		Process: proc,
		Data: map[string]any{
			"kind":            kind,
			"ppid":            re.PPID,
			"uid":             re.UID,
			"rule_id":         re.RuleID,
			"rule_title":      re.RuleTitle,
			"mitre_technique": re.MITRETechnique,
		},
	}
	if re.FilePath != "" || re.Kind == models.RuntimeKindFileOpen {
		evidence.File = &File{TypeID: fileTypeRegular, Path: re.FilePath, Name: path.Base(strings.ReplaceAll(re.FilePath, "\\", "/"))}
	}
	if re.DestIP != "" || re.DestPort != 0 || re.Kind == models.RuntimeKindNetConnect || re.Kind == models.RuntimeKindNetBind {
		evidence.DstEndpoint = &NetworkEndpoint{IP: re.DestIP, Port: int(re.DestPort)}
		evidence.SrcEndpoint = &NetworkEndpoint{Hostname: re.Hostname}
	}
	if re.ContainerID != "" {
		evidence.Container = &Container{UID: re.ContainerID, Name: re.ContainerID}
	}
	ev.Evidences = []Evidence{evidence}
	hostUID := firstNonEmpty(re.HostID, workspaceID, "host")
	hostname := firstNonEmpty(re.Hostname, re.HostID, "unknown")
	ev.Device = &Device{
		UID:      hostUID,
		Hostname: hostname,
		Name:     hostname,
		TypeID:   deviceTypeServer,
		Type:     "Server",
	}
	setUnmapped(&ev, "host_id", re.HostID)
	setUnmapped(&ev, "hostname", re.Hostname)
	setUnmapped(&ev, "kind", re.Kind)
	setUnmapped(&ev, "mitre_technique", re.MITRETechnique)
	if re.SensorMode != "" {
		setUnmapped(&ev, "sensor_mode", re.SensorMode)
	}
	scrubEvent(&ev)
	return ev
}

func caseStatus(state models.CaseState) (int, string) {
	switch state {
	case models.CaseStateInvestigating, models.CaseStateChangeProposed, models.CaseStateDeployed:
		return incidentStatusInProg, incidentStatusNames[incidentStatusInProg]
	case models.CaseStateVerificationBlocked:
		return incidentStatusHold, incidentStatusNames[incidentStatusHold]
	case models.CaseStateVerified:
		return incidentStatusResolved, incidentStatusNames[incidentStatusResolved]
	case models.CaseStateClosed, models.CaseStateAcceptedRisk:
		return incidentStatusClosed, incidentStatusNames[incidentStatusClosed]
	default:
		return incidentStatusNew, incidentStatusNames[incidentStatusNew]
	}
}

func casePriority(sev models.Severity) (int, string) {
	switch sev {
	case models.SeverityCritical:
		return 4, priorityNames[4]
	case models.SeverityHigh:
		return 3, priorityNames[3]
	case models.SeverityMedium:
		return 2, priorityNames[2]
	default:
		return 1, priorityNames[1]
	}
}

func caseTitle(c models.Case) string {
	switch c.Kind {
	case models.CaseKindPackage, models.CaseKindContainerPackage:
		name := firstNonEmpty(c.Target.PackageName, c.Target.Fingerprint)
		if name == "" {
			name = "unknown"
		}
		return "Package case: " + name
	case models.CaseKindPort:
		proto := firstNonEmpty(c.Target.Protocol, "tcp")
		return fmt.Sprintf("Port case: %d/%s", c.Target.Port, proto)
	case models.CaseKindSSH:
		return "SSH configuration case"
	case models.CaseKindTLS:
		return "TLS case: " + firstNonEmpty(c.Target.TLSEndpoint, c.Target.TLSSource, c.Target.ConfigID, "unknown")
	default:
		if c.Target.Fingerprint != "" {
			return "Security case: " + c.Target.Fingerprint
		}
		return "Security case"
	}
}

func caseTargetMap(c models.Case) map[string]any {
	t := c.Target
	out := map[string]any{
		"kind": string(t.Kind),
	}
	if t.Ecosystem != "" {
		out["ecosystem"] = t.Ecosystem
	}
	if t.Manager != "" {
		out["manager"] = t.Manager
	}
	if t.PackageName != "" {
		out["package_name"] = t.PackageName
	}
	if t.Arch != "" {
		out["arch"] = t.Arch
	}
	if t.ImageID != "" {
		out["image_id"] = t.ImageID
	}
	if t.Protocol != "" {
		out["protocol"] = t.Protocol
	}
	if t.Port != 0 {
		out["port"] = t.Port
	}
	if t.NetNamespace != "" {
		out["net_namespace"] = t.NetNamespace
	}
	if t.BindScope != "" {
		out["bind_scope"] = t.BindScope
	}
	if t.SSHFamily != "" {
		out["ssh_family"] = t.SSHFamily
	}
	if t.ConfigID != "" {
		out["config_id"] = t.ConfigID
	}
	if t.TLSSource != "" {
		out["tls_source"] = t.TLSSource
	}
	if t.TLSEndpoint != "" {
		out["tls_endpoint"] = t.TLSEndpoint
	}
	if t.Fingerprint != "" {
		out["fingerprint"] = t.Fingerprint
	}
	return out
}

func caseKey(c models.Case) string {
	if c.CaseKeyHex != "" {
		return c.CaseKeyHex
	}
	if len(c.CaseKey) > 0 {
		return hexBytes(c.CaseKey)
	}
	return ""
}

func hexBytes(raw []byte) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(raw) * 2)
	for _, c := range raw {
		b.WriteByte(digits[(c>>4)&0x0f])
		b.WriteByte(digits[c&0x0f])
	}
	return b.String()
}

func caseTitleFallback(c models.Case) string {
	title := firstNonEmpty(caseTitle(c), "Incident case")
	if c.Episode > 0 {
		title = fmt.Sprintf("%s (episode %d)", title, c.Episode)
	}
	return title
}

func proofSummary(proof models.CaseProof) map[string]any {
	out := map[string]any{
		"id":                    proof.ID,
		"case_id":               proof.CaseID,
		"change_id":             proof.ChangeID,
		"snapshot_id":           proof.SnapshotID,
		"host_revision":         proof.HostRevision,
		"predicate_version":     proof.PredicateVersion,
		"verifier_version":      proof.VerifierVersion,
		"observed_ms":           proof.ObservedMs,
		"verified_ms":           proof.VerifiedMs,
		"member_hash":           firstNonEmpty(proof.MemberHashHex, hexBytes(proof.MemberHash)),
		"evidence_hash":         firstNonEmpty(proof.EvidenceHashHex, hexBytes(proof.EvidenceHash)),
		"payload_hash":          firstNonEmpty(proof.PayloadHashHex, hexBytes(proof.PayloadHash)),
		"signature_b64":         proof.SignatureB64,
		"signing_key_id":        proof.SigningKeyID,
		"governance_event_id":   proof.GovernanceEventID,
		"governance_seq":        proof.GovernanceSeq,
		"governance_entry_hash": firstNonEmpty(proof.GovernanceEntryHex, hexBytes(proof.GovernanceEntryHash)),
	}
	if strings.TrimSpace(proof.ClosureFindingsJSON) != "" {
		var findings []models.CaseProofClosureFinding
		if err := json.Unmarshal([]byte(proof.ClosureFindingsJSON), &findings); err == nil && len(findings) > 0 {
			out["closure_findings"] = findings
		}
	}
	return out
}

func MapCase(c models.Case, proof *models.CaseProof, workspaceID string) Event {
	updatedMs := c.UpdatedMs
	if updatedMs <= 0 {
		updatedMs = c.CreatedMs
	}
	if updatedMs <= 0 {
		updatedMs = time.Now().UTC().UnixMilli()
	}
	createdMs := c.CreatedMs
	if createdMs <= 0 {
		createdMs = updatedMs
	}
	lastSeenMs := c.LastSeenMs
	if lastSeenMs <= 0 {
		lastSeenMs = updatedMs
	}
	sevID, sevName := severityFromModels(c.Severity)
	ev := newEvent(ClassUIDIncidentFinding, sevID, sevName, updatedMs, workspaceID)
	eventTS := updatedMs
	ev.Time = eventTS
	ev.Metadata.LoggedTime = eventTS
	ev.StatusID, ev.Status = caseStatus(c.State)
	ev.PriorityID, ev.Priority = casePriority(c.Severity)
	title := caseTitleFallback(c)
	desc := firstNonEmpty(c.ResolutionReason, c.BlockedReason, title)
	types := sortedUnique([]string{firstNonEmpty(string(c.Kind), "case")})
	if len(types) == 0 {
		types = []string{"case"}
	}
	info := FindingInfo{
		UID:           firstNonEmpty(c.ID, caseKey(c), "case"),
		Title:         title,
		Desc:          desc,
		Types:         types,
		CreatedTime:   createdMs,
		ModifiedTime:  updatedMs,
		FirstSeenTime: createdMs,
		LastSeenTime:  lastSeenMs,
	}
	ev.FindingInfoList = []FindingInfo{info}
	if ack := strings.TrimSpace(c.AcknowledgedBy); ack != "" {
		ev.Assignee = &Entity{UID: ack, Name: ack, Type: "User"}
	} else {
		groupID := firstNonEmpty(workspaceID, "vulnfrog")
		ev.AssigneeGroup = &Entity{UID: groupID, Name: "Vulnfrog Workspace", Type: "Group"}
	}
	setUnmapped(&ev, "case_key", caseKey(c))
	setUnmapped(&ev, "episode", c.Episode)
	setUnmapped(&ev, "kind", string(c.Kind))
	setUnmapped(&ev, "state", string(c.State))
	setUnmapped(&ev, "host_id", c.HostID)
	setUnmapped(&ev, "hostname", c.Hostname)
	setUnmapped(&ev, "target", caseTargetMap(c))
	if c.MemberHashHex != "" || len(c.MemberHash) > 0 {
		setUnmapped(&ev, "member_hash", firstNonEmpty(c.MemberHashHex, hexBytes(c.MemberHash)))
	}
	if c.AcknowledgedBy != "" {
		setUnmapped(&ev, "acknowledged_by", c.AcknowledgedBy)
	}
	if c.ResolutionKind != "" {
		setUnmapped(&ev, "resolution_kind", c.ResolutionKind)
	}
	if c.ResolutionReason != "" {
		setUnmapped(&ev, "resolution_reason", c.ResolutionReason)
	}
	if proof != nil {
		setUnmapped(&ev, "proof", proofSummary(*proof))
	}
	scrubEvent(&ev)
	return ev
}

func complianceSeverity(status string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case models.ControlOutcomeFail:
		return severityIDHigh, severityNames[severityIDHigh]
	case models.ControlOutcomeUnknown, compliance.FrameworkStatusManualReview:
		return severityIDMedium, severityNames[severityIDMedium]
	case models.ControlOutcomePass:
		return severityIDLow, severityNames[severityIDLow]
	case models.ControlOutcomeNotApplicable:
		return severityIDInformational, severityNames[severityIDInformational]
	default:
		return severityIDMedium, severityNames[severityIDMedium]
	}
}

func workspaceResource(workspaceID string) Resource {
	uid := firstNonEmpty(workspaceID, models.DefaultWorkspaceID)
	return Resource{UID: uid, Name: uid, Type: "workspace"}
}

func MapComplianceControl(a models.ComplianceControlAssessment, workspaceID string, now time.Time) Event {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UnixMilli()
	sevID, sevName := complianceSeverity(a.Status)
	ev := newEvent(ClassUIDComplianceFinding, sevID, sevName, nowMs, workspaceID)
	controlID := firstNonEmpty(a.ControlID, a.Family, "control")
	title := firstNonEmpty(fmt.Sprintf("Compliance control %s", controlID))
	desc := fmt.Sprintf("Control %s in family %s has status %s with %d open findings", controlID, firstNonEmpty(a.Family, "unknown"), firstNonEmpty(a.Status, "unknown"), a.OpenFindings)
	ev.FindingInfo = &FindingInfo{
		UID:           controlID,
		Title:         title,
		Desc:          desc,
		Types:         []string{"Compliance"},
		CreatedTime:   nowMs,
		ModifiedTime:  nowMs,
		FirstSeenTime: nowMs,
		LastSeenTime:  nowMs,
	}
	statusID, status := complianceStatus(a.Status)
	standard := firstNonEmpty(a.Family, defaultProductName)
	ev.Compliance = &Compliance{
		Standards:    []string{standard},
		Control:      controlID,
		StatusID:     statusID,
		Status:       status,
		StatusDetail: fmt.Sprintf("assessment_status=%s open_findings=%d", firstNonEmpty(a.Status, "unknown"), a.OpenFindings),
	}
	ev.Resources = []Resource{workspaceResource(workspaceID)}
	setUnmapped(&ev, "control_id", a.ControlID)
	setUnmapped(&ev, "family", a.Family)
	setUnmapped(&ev, "assessment_status", a.Status)
	setUnmapped(&ev, "open_findings", a.OpenFindings)
	scrubEvent(&ev)
	return ev
}

func frameworkSeverity(status string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case compliance.FrameworkStatusFail:
		return severityIDHigh, severityNames[severityIDHigh]
	case compliance.FrameworkStatusUnknown, compliance.FrameworkStatusManualReview:
		return severityIDMedium, severityNames[severityIDMedium]
	case compliance.FrameworkStatusPass:
		return severityIDLow, severityNames[severityIDLow]
	default:
		return severityIDMedium, severityNames[severityIDMedium]
	}
}

func MapComplianceFrameworkControl(frameworkID string, ctrl compliance.FrameworkControlResult, workspaceID string, now time.Time) Event {
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UnixMilli()
	sevID, sevName := frameworkSeverity(ctrl.Status)
	ev := newEvent(ClassUIDComplianceFinding, sevID, sevName, nowMs, workspaceID)
	controlID := firstNonEmpty(ctrl.ControlID, ctrl.Section, "control")
	standard := firstNonEmpty(frameworkID, "framework")
	title := firstNonEmpty(ctrl.Title, fmt.Sprintf("Compliance control %s", controlID))
	desc := firstNonEmpty(ctrl.Description, ctrl.Title, title)
	ev.FindingInfo = &FindingInfo{
		UID:           firstNonEmpty(frameworkID+":"+controlID, controlID, standard),
		Title:         title,
		Desc:          desc,
		Types:         []string{"Compliance"},
		CreatedTime:   nowMs,
		ModifiedTime:  nowMs,
		FirstSeenTime: nowMs,
		LastSeenTime:  nowMs,
	}
	statusID, status := complianceStatus(ctrl.Status)
	detailParts := []string{
		fmt.Sprintf("evidence_mode=%s", firstNonEmpty(ctrl.EvidenceMode, "unknown")),
		fmt.Sprintf("passed_hosts=%d", ctrl.PassedHosts),
		fmt.Sprintf("failed_hosts=%d", ctrl.FailedHosts),
		fmt.Sprintf("unknown_hosts=%d", ctrl.UnknownHosts),
		fmt.Sprintf("manual_hosts=%d", ctrl.ManualHosts),
	}
	if ctrl.AutomatedSubstatus != "" {
		detailParts = append(detailParts, "substatus="+ctrl.AutomatedSubstatus)
	}
	ev.Compliance = &Compliance{
		Standards:    []string{standard},
		Control:      controlID,
		StatusID:     statusID,
		Status:       status,
		StatusDetail: strings.Join(detailParts, " "),
	}
	resources := []Resource{workspaceResource(workspaceID)}
	for _, he := range ctrl.HostEvidence {
		hostUID := firstNonEmpty(he.HostID, he.Hostname, "host")
		resources = append(resources, Resource{
			UID:      hostUID,
			Name:     firstNonEmpty(he.Hostname, he.HostID),
			Type:     "host",
			Hostname: he.Hostname,
			Details:  firstNonEmpty(he.Status, he.Summary),
		})
	}
	ev.Resources = resources
	setUnmapped(&ev, "framework_id", frameworkID)
	setUnmapped(&ev, "control_id", ctrl.ControlID)
	setUnmapped(&ev, "section", ctrl.Section)
	setUnmapped(&ev, "title", ctrl.Title)
	setUnmapped(&ev, "evidence_mode", ctrl.EvidenceMode)
	setUnmapped(&ev, "status", ctrl.Status)
	setUnmapped(&ev, "automated_substatus", ctrl.AutomatedSubstatus)
	setUnmapped(&ev, "passed_hosts", ctrl.PassedHosts)
	setUnmapped(&ev, "failed_hosts", ctrl.FailedHosts)
	setUnmapped(&ev, "unknown_hosts", ctrl.UnknownHosts)
	setUnmapped(&ev, "manual_hosts", ctrl.ManualHosts)
	if ctrl.Remediation != "" {
		setUnmapped(&ev, "remediation", ctrl.Remediation)
	}
	if ctrl.ManualGuidance != "" {
		setUnmapped(&ev, "manual_guidance", ctrl.ManualGuidance)
	}
	if len(ctrl.EvidenceFields) > 0 {
		setUnmapped(&ev, "evidence_fields", sortedUnique(ctrl.EvidenceFields))
	}
	scrubEvent(&ev)
	return ev
}

func ValidateEvent(ev Event) error {
	if ev.Metadata.Version != OCSFVersion {
		return fmt.Errorf("ocsf: metadata.version must be %q", OCSFVersion)
	}
	if strings.TrimSpace(ev.Metadata.Product.Name) == "" || strings.TrimSpace(ev.Metadata.Product.VendorName) == "" || strings.TrimSpace(ev.Metadata.Product.Version) == "" {
		return errors.New("ocsf: metadata.product name, vendor_name, and version are required")
	}
	if ev.Time <= 0 {
		return errors.New("ocsf: time is required and must be positive")
	}
	if ev.CategoryUID != CategoryUIDFindings {
		return fmt.Errorf("ocsf: category_uid must be %d", CategoryUIDFindings)
	}
	if _, ok := classNames[ev.ClassUID]; !ok {
		return fmt.Errorf("ocsf: unsupported class_uid %d", ev.ClassUID)
	}
	if ev.ActivityID < 0 {
		return errors.New("ocsf: invalid activity_id")
	}
	if ev.TypeUID != int64(ev.ClassUID*100+ev.ActivityID) {
		return errors.New("ocsf: type_uid must equal class_uid*100 + activity_id")
	}
	sevName, ok := severityNames[ev.SeverityID]
	if !ok {
		return fmt.Errorf("ocsf: invalid severity_id %d", ev.SeverityID)
	}
	if ev.Severity != sevName {
		return fmt.Errorf("ocsf: severity %q does not match severity_id %d", ev.Severity, ev.SeverityID)
	}
	switch ev.ClassUID {
	case ClassUIDIncidentFinding:
		statusName, ok := incidentStatusNames[ev.StatusID]
		if !ok {
			return fmt.Errorf("ocsf: incident status_id %d is invalid", ev.StatusID)
		}
		if ev.Status != statusName {
			return fmt.Errorf("ocsf: incident status %q does not match status_id %d", ev.Status, ev.StatusID)
		}
	case ClassUIDSecurityFinding:
		statusName, ok := baseStatusNames[ev.StatusID]
		if !ok {
			return fmt.Errorf("ocsf: status_id %d is invalid", ev.StatusID)
		}
		if ev.Status != statusName {
			return fmt.Errorf("ocsf: status %q does not match status_id %d", ev.Status, ev.StatusID)
		}
	default:
		statusName, ok := findingStatusNames[ev.StatusID]
		if !ok {
			return fmt.Errorf("ocsf: finding status_id %d is invalid", ev.StatusID)
		}
		if ev.Status != statusName {
			return fmt.Errorf("ocsf: finding status %q does not match status_id %d", ev.Status, ev.StatusID)
		}
	}
	switch ev.ClassUID {
	case ClassUIDSecurityFinding:
		return validateSecurityFinding(ev)
	case ClassUIDVulnerabilityFinding:
		return validateVulnerabilityFinding(ev)
	case ClassUIDComplianceFinding:
		return validateComplianceFinding(ev)
	case ClassUIDDetectionFinding:
		return validateDetectionFinding(ev)
	case ClassUIDIncidentFinding:
		return validateIncidentFinding(ev)
	default:
		return errors.New("ocsf: unknown class")
	}
}

func validateFindingObject(f *Finding) error {
	if f == nil {
		return errors.New("ocsf: finding is required")
	}
	if strings.TrimSpace(f.UID) == "" || strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Desc) == "" {
		return errors.New("ocsf: finding uid, title, and desc are required")
	}
	if len(f.Types) == 0 {
		return errors.New("ocsf: finding.types must not be empty")
	}
	for _, t := range f.Types {
		if strings.TrimSpace(t) == "" {
			return errors.New("ocsf: finding.types entries must not be empty")
		}
	}
	if f.CreatedTime <= 0 || f.ModifiedTime <= 0 {
		return errors.New("ocsf: finding created_time and modified_time are required")
	}
	return nil
}

func validateFindingInfo(info *FindingInfo, requireAnalytic bool) error {
	if info == nil {
		return errors.New("ocsf: finding_info is required")
	}
	if strings.TrimSpace(info.UID) == "" || strings.TrimSpace(info.Title) == "" {
		return errors.New("ocsf: finding_info uid and title are required")
	}
	if len(info.Types) == 0 {
		return errors.New("ocsf: finding_info.types must not be empty")
	}
	if info.CreatedTime <= 0 || info.ModifiedTime <= 0 {
		return errors.New("ocsf: finding_info created_time and modified_time are required")
	}
	for _, a := range info.Attacks {
		if a.Technique == nil {
			return errors.New("ocsf: finding_info.attacks entries require technique")
		}
		if strings.TrimSpace(a.Technique.UID) == "" || strings.TrimSpace(a.Technique.Name) == "" {
			return errors.New("ocsf: finding_info.attacks technique requires uid and name")
		}
	}
	if requireAnalytic {
		if info.Analytic == nil {
			return errors.New("ocsf: finding_info.analytic is required")
		}
		if strings.TrimSpace(info.Analytic.UID) == "" || strings.TrimSpace(info.Analytic.Name) == "" {
			return errors.New("ocsf: analytic uid and name are required")
		}
		if info.Analytic.TypeID != analyticTypeRule {
			return errors.New("ocsf: analytic type_id must be 1")
		}
	}
	return nil
}

func validateResources(resources []Resource) error {
	if len(resources) == 0 {
		return errors.New("ocsf: resources must not be empty")
	}
	for _, r := range resources {
		if strings.TrimSpace(r.UID) == "" || strings.TrimSpace(r.Type) == "" {
			return errors.New("ocsf: resource uid and type are required")
		}
	}
	return nil
}

func validateComplianceObject(c *Compliance) error {
	if c == nil {
		return errors.New("ocsf: compliance is required")
	}
	if len(c.Standards) == 0 {
		return errors.New("ocsf: compliance.standards must not be empty")
	}
	for _, s := range c.Standards {
		if strings.TrimSpace(s) == "" {
			return errors.New("ocsf: compliance.standards entries must not be empty")
		}
	}
	if strings.TrimSpace(c.Control) == "" || strings.TrimSpace(c.Status) == "" {
		return errors.New("ocsf: compliance control and status are required")
	}
	if c.StatusID < complianceStatusUnknown || c.StatusID > complianceStatusFail {
		return fmt.Errorf("ocsf: invalid compliance status_id %d", c.StatusID)
	}
	return nil
}

func validateSecurityFinding(ev Event) error {
	if ev.FindingInfo != nil || len(ev.FindingInfoList) > 0 {
		return errors.New("ocsf: class 2001 must not include finding_info")
	}
	if len(ev.Vulnerabilities) > 0 || len(ev.Evidences) > 0 || ev.Device != nil {
		return errors.New("ocsf: class 2001 includes unsupported class-specific fields")
	}
	if err := validateFindingObject(ev.Finding); err != nil {
		return err
	}
	stateName, ok := stateNames[ev.StateID]
	if !ok {
		return fmt.Errorf("ocsf: invalid state_id %d", ev.StateID)
	}
	if ev.State != stateName {
		return fmt.Errorf("ocsf: state %q does not match state_id %d", ev.State, ev.StateID)
	}
	if err := validateResources(ev.Resources); err != nil {
		return err
	}
	return validateComplianceObject(ev.Compliance)
}

func validateVulnerabilityFinding(ev Event) error {
	if ev.Finding != nil || len(ev.FindingInfoList) > 0 || len(ev.Evidences) > 0 || ev.Device != nil {
		return errors.New("ocsf: class 2002 includes unsupported class-specific fields")
	}
	if err := validateFindingInfo(ev.FindingInfo, false); err != nil {
		return err
	}
	if len(ev.Vulnerabilities) == 0 {
		return errors.New("ocsf: vulnerabilities must not be empty")
	}
	prev := ""
	for _, v := range ev.Vulnerabilities {
		if v.CVE == nil || strings.TrimSpace(v.CVE.UID) == "" {
			return errors.New("ocsf: vulnerability.cve.uid is required")
		}
		if !cvePattern.MatchString(v.CVE.UID) {
			return fmt.Errorf("ocsf: invalid CVE id %q", v.CVE.UID)
		}
		if prev != "" && v.CVE.UID <= prev {
			return errors.New("ocsf: vulnerabilities must be sorted ascending by CVE id")
		}
		prev = v.CVE.UID
		if v.Remediation != nil && strings.TrimSpace(v.Remediation.Desc) == "" {
			return errors.New("ocsf: vulnerability.remediation.desc is required")
		}
		for _, pkg := range v.AffectedPackages {
			if strings.TrimSpace(pkg.Name) == "" || strings.TrimSpace(pkg.Version) == "" {
				return errors.New("ocsf: affected_packages entries require name and version")
			}
		}
	}
	if len(ev.Resources) > 0 {
		if err := validateResources(ev.Resources); err != nil {
			return err
		}
	}
	return nil
}

func validateComplianceFinding(ev Event) error {
	if ev.Finding != nil || len(ev.FindingInfoList) > 0 || len(ev.Vulnerabilities) > 0 || len(ev.Evidences) > 0 || ev.Device != nil {
		return errors.New("ocsf: class 2003 includes unsupported class-specific fields")
	}
	if err := validateFindingInfo(ev.FindingInfo, false); err != nil {
		return err
	}
	if err := validateComplianceObject(ev.Compliance); err != nil {
		return err
	}
	return validateResources(ev.Resources)
}

func validateDetectionFinding(ev Event) error {
	if ev.Finding != nil || len(ev.FindingInfoList) > 0 || ev.Compliance != nil || len(ev.Vulnerabilities) > 0 {
		return errors.New("ocsf: class 2004 includes unsupported class-specific fields")
	}
	if err := validateFindingInfo(ev.FindingInfo, true); err != nil {
		return err
	}
	if len(ev.Evidences) == 0 {
		return errors.New("ocsf: evidences must not be empty")
	}
	for _, e := range ev.Evidences {
		if e.Process == nil && e.File == nil && e.SrcEndpoint == nil && e.DstEndpoint == nil && e.Container == nil && len(e.Data) == 0 {
			return errors.New("ocsf: evidence entry must include at least one detail")
		}
		if e.File != nil {
			if err := validateFileObject(e.File, "evidence.file"); err != nil {
				return err
			}
		}
		if e.Process != nil {
			if strings.TrimSpace(e.Process.Name) == "" && e.Process.PID == 0 {
				return errors.New("ocsf: process evidence requires name or pid")
			}
			if e.Process.File != nil {
				if err := validateFileObject(e.Process.File, "process.file"); err != nil {
					return err
				}
			}
		}
	}
	if ev.Device == nil {
		return errors.New("ocsf: device is required")
	}
	if strings.TrimSpace(ev.Device.UID) == "" && strings.TrimSpace(ev.Device.Hostname) == "" {
		return errors.New("ocsf: device uid or hostname is required")
	}
	if ev.Device.TypeID < 0 {
		return errors.New("ocsf: invalid device type_id")
	}
	return nil
}

func validateFileObject(f *File, field string) error {
	if f == nil {
		return nil
	}
	if f.TypeID <= 0 {
		return fmt.Errorf("ocsf: %s.type_id is required", field)
	}
	if strings.TrimSpace(f.Path) == "" && strings.TrimSpace(f.Name) == "" {
		return fmt.Errorf("ocsf: %s requires path or name", field)
	}
	return nil
}

func validateIncidentFinding(ev Event) error {
	if ev.Finding != nil || ev.FindingInfo != nil || ev.Compliance != nil || len(ev.Vulnerabilities) > 0 || len(ev.Evidences) > 0 || ev.Device != nil {
		return errors.New("ocsf: class 2005 includes unsupported class-specific fields")
	}
	if len(ev.FindingInfoList) == 0 {
		return errors.New("ocsf: finding_info_list must not be empty")
	}
	for i := range ev.FindingInfoList {
		if err := validateFindingInfo(&ev.FindingInfoList[i], false); err != nil {
			return err
		}
	}
	if _, ok := priorityNames[ev.PriorityID]; !ok {
		return fmt.Errorf("ocsf: invalid priority_id %d", ev.PriorityID)
	}
	if ev.Assignee == nil && ev.AssigneeGroup == nil {
		return errors.New("ocsf: incident finding requires assignee or assignee_group")
	}
	if ev.Assignee != nil && strings.TrimSpace(ev.Assignee.UID) == "" && strings.TrimSpace(ev.Assignee.Name) == "" {
		return errors.New("ocsf: assignee requires uid or name")
	}
	if ev.AssigneeGroup != nil && strings.TrimSpace(ev.AssigneeGroup.UID) == "" && strings.TrimSpace(ev.AssigneeGroup.Name) == "" {
		return errors.New("ocsf: assignee_group requires uid or name")
	}
	return nil
}

func MarshalDeterministic(ev Event) ([]byte, error) {
	if err := ValidateEvent(ev); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEventBytes {
		return nil, fmt.Errorf("ocsf: event exceeds %d byte limit", MaxEventBytes)
	}
	return raw, nil
}

func scrubString(s string) string {
	if s == "" {
		return s
	}
	out := collectors.ScrubSecrets(s)
	trimmed := strings.TrimSpace(out)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if sanitized := secret.SanitizeURLSecrets(trimmed); sanitized != "" {
			out = collectors.ScrubSecrets(sanitized)
		}
	}
	return out
}

func scrubEvent(ev *Event) {
	if ev == nil {
		return
	}
	scrubValue(reflect.ValueOf(ev), false)
}

func scrubValue(v reflect.Value, redactAll bool) {
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			scrubValue(v.Elem(), redactAll)
		}
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		cleaned := scrubDeepMode(v.Elem(), redactAll)
		if v.CanSet() && cleaned.IsValid() && cleaned.Type().AssignableTo(v.Type()) {
			v.Set(cleaned)
		}
	case reflect.Struct:
		t := v.Type()
		mask := scrubSensitiveFieldMask(t)
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if !f.CanSet() {
				continue
			}
			fieldRedact := redactAll || mask[i]
			scrubValue(f, fieldRedact)
		}
	case reflect.String:
		if v.CanSet() {
			if redactAll {
				v.SetString(collectors.RedactedValue)
			} else {
				v.SetString(scrubString(v.String()))
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return
		}
		for i := 0; i < v.Len(); i++ {
			elem := v.Index(i)
			if elem.CanSet() {
				scrubValue(elem, redactAll)
			}
		}
	case reflect.Map:
		if v.IsNil() || !v.CanSet() {
			return
		}
		v.Set(scrubDeepMode(v, redactAll))
	default:
		if redactAll && v.CanSet() && (v.Kind() == reflect.Bool || isScalarReflectKind(v.Kind())) {
			if inner := redactedSensitiveScalar(v); inner.IsValid() {
				v.Set(inner)
			}
		}
	}
}

func scrubDeep(v reflect.Value) reflect.Value {
	return scrubDeepMode(v, false)
}

func scrubDeepMode(v reflect.Value, redactAll bool) reflect.Value {
	if !v.IsValid() {
		return v
	}
	switch v.Kind() {
	case reflect.String:
		if redactAll {
			return reflect.ValueOf(collectors.RedactedValue).Convert(v.Type())
		}
		return reflect.ValueOf(scrubString(v.String())).Convert(v.Type())
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		if redactAll {
			elem := v.Elem()
			if elem.Kind() == reflect.String || elem.Kind() == reflect.Bool || isScalarReflectKind(elem.Kind()) {
				out := reflect.New(v.Type()).Elem()
				redacted := reflect.ValueOf(collectors.RedactedValue)
				if redacted.Type().AssignableTo(v.Type()) {
					out.Set(redacted)
					return out
				}
				if inner := redactedSensitiveScalar(elem); inner.IsValid() && inner.Type().AssignableTo(v.Type()) {
					out.Set(inner)
					return out
				}
			}
		}
		inner := scrubDeepMode(v.Elem(), redactAll)
		out := reflect.New(v.Type()).Elem()
		if inner.IsValid() && inner.Type().AssignableTo(v.Type()) {
			out.Set(inner)
		}
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(scrubDeepMode(v.Elem(), redactAll))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		t := v.Type()
		mask := scrubSensitiveFieldMask(t)
		for i := 0; i < out.NumField(); i++ {
			f := out.Field(i)
			if f.CanSet() {
				fieldRedact := redactAll || mask[i]
				f.Set(scrubDeepMode(f, fieldRedact))
			}
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(scrubDeepMode(v.Index(i), redactAll))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(scrubDeepMode(v.Index(i), redactAll))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			rawKey := iter.Key()
			key := scrubDeepMode(rawKey, false)
			sensitive := redactAll || (rawKey.Kind() == reflect.String && isScrubSensitiveKey(rawKey.String()))
			out.SetMapIndex(key, scrubDeepMode(iter.Value(), sensitive))
		}
		return out
	default:
		if redactAll && (v.Kind() == reflect.Bool || isScalarReflectKind(v.Kind())) {
			if inner := redactedSensitiveScalar(v); inner.IsValid() {
				return inner
			}
		}
		return v
	}
}

var scrubSensitiveKeyTokens = map[string]struct{}{
	"password":      {},
	"pass":          {},
	"passwd":        {},
	"pwd":           {},
	"secret":        {},
	"token":         {},
	"apikey":        {},
	"authorization": {},
	"auth":          {},
	"cookie":        {},
	"privatekey":    {},
	"credential":    {},
	"bearer":        {},
	"sharedkey":     {},
	"accesskey":     {},
	"sessionid":     {},
	"signingkey":    {},
}

var scrubSensitiveFragments = []string{"password", "passwd", "secret", "token", "apikey", "authorization", "cookie", "privatekey", "credential", "sharedkey", "accesskey", "sessionid", "signingkey"}

var scrubSensitiveFieldMaskCache sync.Map

func scrubSensitiveFieldMask(t reflect.Type) []bool {
	if cached, ok := scrubSensitiveFieldMaskCache.Load(t); ok {
		return cached.([]bool)
	}
	mask := make([]bool, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		mask[i] = isScrubSensitiveKey(t.Field(i).Name)
	}
	actual, _ := scrubSensitiveFieldMaskCache.LoadOrStore(t, mask)
	return actual.([]bool)
}

func normalizeScrubKey(lower string) string {
	first := strings.IndexAny(lower, "_- .")
	if first < 0 {
		return lower
	}
	var b strings.Builder
	b.Grow(len(lower))
	b.WriteString(lower[:first])
	for i := first; i < len(lower); i++ {
		switch lower[i] {
		case '_', '-', '.', ' ':
		default:
			b.WriteByte(lower[i])
		}
	}
	return b.String()
}

func isScrubAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isScrubSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	normalized := normalizeScrubKey(lower)
	if _, ok := scrubSensitiveKeyTokens[normalized]; ok {
		return true
	}
	for i := 0; i < len(lower); {
		for i < len(lower) && !isScrubAlnum(lower[i]) {
			i++
		}
		start := i
		for i < len(lower) && isScrubAlnum(lower[i]) {
			i++
		}
		if start < i {
			if _, ok := scrubSensitiveKeyTokens[lower[start:i]]; ok {
				return true
			}
		}
	}
	for _, frag := range scrubSensitiveFragments {
		if strings.Contains(normalized, frag) {
			return true
		}
	}
	return false
}

func isScalarReflectKind(kind reflect.Kind) bool {
	switch kind {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return true
	}
	return false
}

func redactedSensitiveScalar(v reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	redacted := reflect.ValueOf(collectors.RedactedValue)
	if redacted.Type().AssignableTo(v.Type()) {
		return redacted
	}
	if redacted.Type().ConvertibleTo(v.Type()) {
		return redacted.Convert(v.Type())
	}
	return reflect.Value{}
}

func scrubErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	return truncateUTF8(scrubString(collectors.ScrubSecrets(netutilRedact(err))), 1024)
}

func netutilRedact(err error) string {
	if err == nil {
		return ""
	}
	return redactURLError(err).Error()
}

func truncatedError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(scrubErrorMessage(err))
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
