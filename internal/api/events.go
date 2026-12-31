package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type apiEventKindSpec struct {
	name  string
	perms []string
}

var apiEventKinds = []apiEventKindSpec{
	{name: store.SignalKindRuntimeDetected, perms: []string{models.PermFindingsRead, models.PermRuntimeRead}},
	{name: store.SignalKindFIMChanged, perms: []string{models.PermFindingsRead, models.PermFIMRead}},
	{name: store.SignalKindAttackPathOpened, perms: []string{models.PermFindingsRead}},
	{name: store.SignalKindCVEKEV, perms: []string{models.PermFindingsRead}},
	{name: store.SignalKindFindingCritical, perms: []string{models.PermFindingsRead}},
}

func (s *Server) registerEventRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/events", s.withPerm(models.PermFindingsRead, s.handleListEvents))
}

func lookupAPIEventKind(kind string) (apiEventKindSpec, bool) {
	for _, spec := range apiEventKinds {
		if spec.name == kind {
			return spec, true
		}
	}
	return apiEventKindSpec{}, false
}

func (spec apiEventKindSpec) allowed(p *auth.Principal) bool {
	if p == nil {
		return false
	}
	for _, perm := range spec.perms {
		if !p.HasPermission(perm) {
			return false
		}
	}
	return true
}

func parseEventKindsParam(values []string, p *auth.Principal) ([]string, int, string) {
	seen := map[string]struct{}{}
	var requested []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			k := strings.TrimSpace(part)
			if k == "" {
				continue
			}
			spec, ok := lookupAPIEventKind(k)
			if !ok {
				return nil, http.StatusBadRequest, "invalid event kind"
			}
			if !spec.allowed(p) {
				return nil, http.StatusForbidden, "forbidden: missing permission for event kind " + k
			}
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				requested = append(requested, k)
			}
		}
	}
	if len(requested) > 0 {
		return requested, 0, ""
	}
	allowed := make([]string, 0, len(apiEventKinds))
	for _, spec := range apiEventKinds {
		if spec.allowed(p) {
			allowed = append(allowed, spec.name)
		}
	}
	return allowed, 0, ""
}

type apiNativeEvent struct {
	ID         string                 `json:"id"`
	Cursor     string                 `json:"cursor"`
	Kind       string                 `json:"kind"`
	Seq        int64                  `json:"seq"`
	OccurredAt time.Time              `json:"occurred_at"`
	HostID     string                 `json:"host_id"`
	FindingID  string                 `json:"finding_id"`
	Category   models.FindingCategory `json:"category"`
	Severity   models.Severity        `json:"severity"`
	RuleID     string                 `json:"rule_id,omitempty"`
	Change     string                 `json:"change"`
}

func synthesizeFindingFromSignal(rec store.SignalRecord) models.Finding {
	sev := store.SeverityFromRank(rec.SeverityRank)
	if sev == "" {
		sev = models.SeverityInfo
	}
	ruleID := rec.RuleID
	if ruleID == "" {
		ruleID = rec.Kind
	}
	title := fmt.Sprintf("Signal %s (%s)", rec.Kind, rec.ChangeKind)
	return models.Finding{
		ID:          rec.FindingID,
		WorkspaceID: rec.WorkspaceID,
		HostID:      rec.HostID,
		Hostname:    rec.HostID,
		Fingerprint: rec.EventID,
		RuleID:      ruleID,
		Category:    rec.Category,
		Severity:    sev,
		Status:      models.FindingStatusOpen,
		Title:       title,
		Description: title,
		FirstSeenAt: rec.OccurredAt,
		LastSeenAt:  rec.OccurredAt,
	}
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	limit, ok := parseLimitParam(r, store.DefaultSignalPollLimit, store.MaxSignalPollLimit)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	format := strings.ToLower(strings.TrimSpace(query.Get("format")))
	if format == "" {
		format = "native"
	}
	if format != "native" && format != "ocsf" {
		writeError(w, http.StatusBadRequest, "invalid format")
		return
	}

	var minSeverityRank int
	if rawSev := strings.ToLower(strings.TrimSpace(query.Get("min_severity"))); rawSev != "" {
		rank := models.SeverityRank(models.Severity(rawSev))
		if rank == 0 {
			writeError(w, http.StatusBadRequest, "invalid min_severity")
			return
		}
		minSeverityRank = rank
	}

	kinds, errStatus, errMsg := parseEventKindsParam(query["kind"], p)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}

	ctx := r.Context()
	page, err := s.store.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{
		WorkspaceID:     p.WorkspaceID,
		AfterID:         strings.TrimSpace(query.Get("after_id")),
		Kinds:           kinds,
		HostID:          strings.TrimSpace(query.Get("host_id")),
		MinSeverityRank: minSeverityRank,
		Limit:           limit,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "invalid after_id")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to list events")
		return
	}

	if format == "ocsf" {
		findingIDs := make([]string, 0, len(page.Records))
		seenIDs := make(map[string]struct{}, len(page.Records))
		for _, rec := range page.Records {
			if rec.FindingID != "" {
				if _, dup := seenIDs[rec.FindingID]; !dup {
					seenIDs[rec.FindingID] = struct{}{}
					findingIDs = append(findingIDs, rec.FindingID)
				}
			}
		}
		findingsByID := map[string]models.Finding{}
		if len(findingIDs) > 0 {
			loaded, ferr := s.store.GetFindingsByIDs(ctx, p.WorkspaceID, findingIDs)
			if ferr != nil {
				writeError(w, http.StatusInternalServerError, "unable to load event findings")
				return
			}
			findingsByID = loaded
		}
		ocsfEvents := make([]ocsf.Event, 0, len(page.Records))
		for _, rec := range page.Records {
			f, found := findingsByID[rec.FindingID]
			if !found {
				f = synthesizeFindingFromSignal(rec)
			}
			ev := ocsf.MapFinding(f, p.WorkspaceID, rec.OccurredAt)
			if err := ocsf.ValidateEvent(ev); err != nil {
				ev = ocsf.MapFinding(synthesizeFindingFromSignal(rec), p.WorkspaceID, rec.OccurredAt)
			}
			ocsfEvents = append(ocsfEvents, ev)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"format":        "ocsf",
			"events":        ocsfEvents,
			"next_after_id": page.NextAfterID,
			"has_more":      page.HasMore,
		})
		return
	}

	events := make([]apiNativeEvent, 0, len(page.Records))
	for _, rec := range page.Records {
		events = append(events, apiNativeEvent{
			ID:         rec.EventID,
			Cursor:     strconv.FormatInt(rec.RowID, 10),
			Kind:       rec.Kind,
			Seq:        rec.Seq,
			OccurredAt: rec.OccurredAt,
			HostID:     rec.HostID,
			FindingID:  rec.FindingID,
			Category:   rec.Category,
			Severity:   store.SeverityFromRank(rec.SeverityRank),
			RuleID:     rec.RuleID,
			Change:     rec.ChangeKind,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"format":        "native",
		"events":        events,
		"next_after_id": page.NextAfterID,
		"has_more":      page.HasMore,
	})
}
