package ticketing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var newAdapter = NewProviderAdapter

type SyncTicketRequest struct {
	IntegrationID      string
	EntityType         string
	EntityID           string
	Fingerprint        string
	FindingFirstSeenMs int64
	FirstSeenAt        time.Time
	CaseCreatedMs      int64
	Title              string
	Description        string
	Severity           models.Severity
	KEV                bool
	SLADueAt           *time.Time
	OwnerTag           string
	ExternalURL        string
	Finding            *models.Finding
	Case               *models.Case
}

type TicketSyncOutboxPayload struct {
	CaseID string `json:"case_id"`
	Action string `json:"action"`
	HostID string `json:"host_id"`
}

func ComputeDedupeKey(workspaceID, entityType, entityKey string) string {
	h := sha256.New()
	h.Write([]byte("vulnfrog.ticket.v1\x00"))
	h.Write([]byte(workspaceID))
	h.Write([]byte{0})
	h.Write([]byte(entityType))
	h.Write([]byte{0})
	h.Write([]byte(entityKey))
	return hex.EncodeToString(h.Sum(nil))
}

func ticketDedupeTag(dedupeKey string) string {
	short := dedupeKey
	if len(short) > 40 {
		short = short[:40]
	}
	return "vulnfrog-" + short
}

func ComputeSLADueAt(sev models.Severity, kev bool, anchor time.Time, policy *models.Policy) *time.Time {
	if anchor.IsZero() {
		return nil
	}
	days := analyzer.SLADaysForFindingWithPolicy(sev, kev, policy)
	if days <= 0 {
		return nil
	}
	due := anchor.Add(time.Duration(days) * 24 * time.Hour).UTC()
	return &due
}

type syncLinkInput struct {
	link        models.TicketLink
	title       string
	description string
	severity    models.Severity
}

func syncRequestLinkInput(workspaceID string, req SyncTicketRequest, now time.Time, policy *models.Policy) (syncLinkInput, error) {
	entityType := strings.ToLower(strings.TrimSpace(req.EntityType))
	fingerprint := strings.TrimSpace(req.Fingerprint)
	entityID := strings.TrimSpace(req.EntityID)
	firstSeen := req.FirstSeenAt
	firstSeenMs := req.FindingFirstSeenMs
	title := req.Title
	description := req.Description
	severity := req.Severity
	kev := req.KEV
	caseCreatedMs := req.CaseCreatedMs
	ownerTag := req.OwnerTag
	if req.Finding != nil {
		if entityType == "" {
			entityType = "finding"
		}
		if entityID == "" {
			entityID = req.Finding.ID
		}
		if fingerprint == "" {
			fingerprint = req.Finding.Fingerprint
		}
		if firstSeen.IsZero() {
			firstSeen = req.Finding.FirstSeenAt
		}
		if title == "" {
			title = req.Finding.Title
		}
		if description == "" {
			description = req.Finding.Description
		}
		if severity == "" {
			severity = req.Finding.Severity
		}
		if req.Finding.KEV {
			kev = true
		}
	}
	if req.Case != nil {
		if entityType == "" {
			entityType = "case"
		}
		if entityID == "" {
			entityID = req.Case.ID
		}
		if severity == "" {
			severity = req.Case.Severity
		}
		if caseCreatedMs == 0 {
			caseCreatedMs = req.Case.CreatedMs
		}
		if title == "" {
			title = "Security case " + req.Case.ID
		}
	}
	if entityType == "" {
		return syncLinkInput{}, errors.New("ticket sync: entity_type is required")
	}
	var entityKey string
	switch entityType {
	case "finding":
		if firstSeenMs == 0 && !firstSeen.IsZero() {
			firstSeenMs = firstSeen.UnixMilli()
		}
		if firstSeenMs <= 0 {
			return syncLinkInput{}, errors.New("ticket sync: finding first_seen_at is required")
		}
		if fingerprint == "" {
			return syncLinkInput{}, errors.New("ticket sync: finding fingerprint is required")
		}
		entityKey = fingerprint + ":" + strconv.FormatInt(firstSeenMs, 10)
	case "case":
		if entityID == "" {
			return syncLinkInput{}, errors.New("ticket sync: case entity_id is required")
		}
		entityKey = entityID
	default:
		if entityID == "" {
			return syncLinkInput{}, fmt.Errorf("ticket sync: unsupported entity_type %q", entityType)
		}
		entityKey = entityID
	}
	if strings.TrimSpace(title) == "" {
		title = "Vulnfrog " + entityType + " " + entityID
	}
	if strings.TrimSpace(ownerTag) == "" {
		ownerTag = "vulnfrog"
	}
	dedupeKey := ComputeDedupeKey(workspaceID, entityType, entityKey)
	var anchor time.Time
	if entityType == "finding" {
		anchor = time.UnixMilli(firstSeenMs).UTC()
	} else if caseCreatedMs > 0 {
		anchor = time.UnixMilli(caseCreatedMs).UTC()
	} else if !firstSeen.IsZero() {
		anchor = firstSeen.UTC()
	}
	slaDueAt := ComputeSLADueAt(severity, kev, anchor, policy)
	if slaDueAt == nil && req.SLADueAt != nil {
		slaDueAt = req.SLADueAt
	}
	link := models.TicketLink{
		ID:                 id.New("tl"),
		WorkspaceID:        workspaceID,
		IntegrationID:      req.IntegrationID,
		DedupeKey:          dedupeKey,
		EntityType:         entityType,
		EntityID:           entityID,
		Fingerprint:        fingerprint,
		FindingFirstSeenMs: firstSeenMs,
		Status:             "open",
		SyncState:          "creating",
		AttemptVersion:     1,
		OwnerTag:           ownerTag,
		SLADueAt:           slaDueAt,
		CreatedAt:          now.UTC(),
		UpdatedAt:          now.UTC(),
	}
	return syncLinkInput{link: link, title: title, description: description, severity: severity}, nil
}

func SyncTicket(ctx context.Context, st store.Store, workspaceID string, req SyncTicketRequest, policy *models.Policy, now time.Time) (*models.TicketLink, bool, error) {
	if st == nil {
		return nil, false, errors.New("ticket sync: store is required")
	}
	if strings.TrimSpace(workspaceID) == "" {
		return nil, false, errors.New("ticket sync: workspace_id is required")
	}
	if strings.TrimSpace(req.IntegrationID) == "" {
		return nil, false, errors.New("ticket sync: integration_id is required")
	}
	now = now.UTC()
	integ, err := st.GetTicketIntegration(ctx, workspaceID, req.IntegrationID)
	if err != nil {
		return nil, false, scrubTicketError("ticket sync", err)
	}
	if integ == nil {
		return nil, false, errors.New("ticket sync: integration not found")
	}
	if !integ.Enabled {
		return nil, false, errors.New("ticket sync: integration is disabled")
	}
	adapter, err := newAdapter(*integ)
	if err != nil {
		return nil, false, scrubTicketError("ticket sync", err)
	}
	linkInput, err := syncRequestLinkInput(workspaceID, req, now, policy)
	if err != nil {
		return nil, false, err
	}
	existing, reserved, attemptVersion, err := st.ReserveTicketLink(ctx, store.TicketLinkReservationParams{
		Link:                         linkInput.link,
		ExpectedIntegrationUpdatedAt: &integ.UpdatedAt,
		Now:                          now,
		StaleAfter:                   store.TicketLinkReservationStaleAfter,
	})
	if err != nil {
		return nil, false, scrubTicketError("ticket sync", err)
	}
	if !reserved {
		if existing == nil {
			return nil, false, store.ErrTicketReservationPending
		}
		return existing, false, nil
	}
	linkID := linkInput.link.ID
	if existing != nil && existing.ID != "" {
		linkID = existing.ID
	}
	result := linkInput.link
	if existing != nil {
		result = *existing
		result.ID = linkID
		result.IntegrationID = req.IntegrationID
		result.DedupeKey = linkInput.link.DedupeKey
		result.EntityType = linkInput.link.EntityType
		result.EntityID = linkInput.link.EntityID
		result.Fingerprint = linkInput.link.Fingerprint
		result.FindingFirstSeenMs = linkInput.link.FindingFirstSeenMs
		if linkInput.link.SLADueAt != nil {
			result.SLADueAt = linkInput.link.SLADueAt
		}
		if result.OwnerTag == "" {
			result.OwnerTag = linkInput.link.OwnerTag
		}
	}
	result.ID = linkID
	result.WorkspaceID = workspaceID
	result.IntegrationID = req.IntegrationID
	result.AttemptVersion = attemptVersion
	result.SyncState = "creating"
	result.LastError = ""
	result.UpdatedAt = now
	if result.CreatedAt.IsZero() {
		result.CreatedAt = now
	}
	dedupeTag := ticketDedupeTag(linkInput.link.DedupeKey)
	createReq := CreateTicketRequest{
		WorkspaceID:        workspaceID,
		IntegrationID:      req.IntegrationID,
		DedupeKey:          linkInput.link.DedupeKey,
		DedupeTag:          dedupeTag,
		EntityType:         linkInput.link.EntityType,
		EntityID:           linkInput.link.EntityID,
		Fingerprint:        linkInput.link.Fingerprint,
		FindingFirstSeenMs: linkInput.link.FindingFirstSeenMs,
		Title:              linkInput.title,
		Description:        linkInput.description,
		Severity:           linkInput.severity,
		SLADueAt:           linkInput.link.SLADueAt,
		OwnerTag:           linkInput.link.OwnerTag,
		ExternalURL:        req.ExternalURL,
	}
	var remote *RemoteTicket
	if existing != nil && strings.TrimSpace(existing.ExternalID) != "" {
		remote = &RemoteTicket{ExternalID: existing.ExternalID, ExternalURL: existing.ExternalURL, Status: existing.Status}
	} else if existing != nil {
		found, findErr := adapter.FindByDedupeKey(ctx, dedupeTag)
		if findErr != nil {
			lastSynced := now
			_ = st.FinalizeTicketLink(ctx, store.TicketLinkFinalizeParams{
				WorkspaceID:            workspaceID,
				LinkID:                 linkID,
				ExpectedAttemptVersion: attemptVersion,
				ExternalID:             result.ExternalID,
				ExternalURL:            result.ExternalURL,
				Status:                 defaultString(result.Status, "open"),
				SyncState:              "failed",
				LastError:              collectors.ScrubSecrets(findErr.Error()),
				LastSyncedAt:           &lastSynced,
				UpdatedAt:              now,
			})
			return nil, false, scrubTicketError("ticket sync", findErr)
		}
		if found != nil && strings.TrimSpace(found.ExternalID) != "" {
			remote = found
		}
	}
	if remote == nil {
		created, createErr := adapter.CreateIssue(ctx, createReq)
		if createErr != nil {
			lastSynced := now
			_ = st.FinalizeTicketLink(ctx, store.TicketLinkFinalizeParams{
				WorkspaceID:            workspaceID,
				LinkID:                 linkID,
				ExpectedAttemptVersion: attemptVersion,
				ExternalID:             result.ExternalID,
				ExternalURL:            result.ExternalURL,
				Status:                 defaultString(result.Status, "open"),
				SyncState:              "failed",
				LastError:              collectors.ScrubSecrets(createErr.Error()),
				LastSyncedAt:           &lastSynced,
				UpdatedAt:              now,
			})
			return nil, false, scrubTicketError("ticket sync", createErr)
		}
		remote = &created
	}
	status := NormalizeTicketStatus(remote.Status)
	syncState := "synced"
	if status == "closed" {
		syncState = "closed"
	}
	lastSynced := now
	err = st.FinalizeTicketLink(ctx, store.TicketLinkFinalizeParams{
		WorkspaceID:            workspaceID,
		LinkID:                 linkID,
		ExpectedAttemptVersion: attemptVersion,
		ExternalID:             remote.ExternalID,
		ExternalURL:            remote.ExternalURL,
		Status:                 status,
		SyncState:              syncState,
		LastError:              "",
		LastSyncedAt:           &lastSynced,
		UpdatedAt:              now,
	})
	if err != nil {
		return nil, false, err
	}
	result.ExternalID = remote.ExternalID
	result.ExternalURL = remote.ExternalURL
	result.Status = status
	result.SyncState = syncState
	result.LastError = ""
	result.LastSyncedAt = &lastSynced
	result.UpdatedAt = now
	return &result, true, nil
}

func PullTicketStatus(ctx context.Context, st store.Store, workspaceID, linkID string, now time.Time) (*models.TicketLink, error) {
	if st == nil {
		return nil, errors.New("ticket pull: store is required")
	}
	now = now.UTC()
	link, err := st.GetTicketLink(ctx, workspaceID, linkID)
	if err != nil {
		return nil, scrubTicketError("ticket pull", err)
	}
	if link == nil {
		return nil, errors.New("ticket pull: link not found")
	}
	if link.Status == "closed" || link.SyncState == "closing" || link.SyncState == "close_pending" || link.SyncState == "closed" || link.SyncState == "creating" {
		return nil, store.ErrConflict
	}
	if strings.TrimSpace(link.ExternalID) == "" {
		return nil, errors.New("ticket pull: link has no external_id")
	}
	integ, err := st.GetTicketIntegration(ctx, workspaceID, link.IntegrationID)
	if err != nil {
		return nil, scrubTicketError("ticket pull", err)
	}
	if integ == nil {
		return nil, errors.New("ticket pull: integration not found")
	}
	if !integ.Enabled {
		return nil, errors.New("ticket pull: integration is disabled")
	}
	adapter, err := newAdapter(*integ)
	if err != nil {
		return nil, scrubTicketError("ticket pull", err)
	}
	rawStatus, err := adapter.GetStatus(ctx, link.ExternalID)
	if err != nil {
		return nil, scrubTicketError("ticket pull", err)
	}
	status := NormalizeTicketStatus(rawStatus)
	remoteClosed := link.RemoteClosed || status == "closed"
	syncState := "synced"
	if status == "closed" {
		syncState = "closed"
	}
	lastSynced := now
	err = st.UpdateTicketLinkSyncState(ctx, store.TicketLinkSyncStateParams{
		WorkspaceID:            workspaceID,
		LinkID:                 link.ID,
		Status:                 status,
		SyncState:              syncState,
		CommentPosted:          link.CommentPosted,
		RemoteClosed:           remoteClosed,
		VerifiedProofID:        link.VerifiedProofID,
		OwnerTag:               link.OwnerTag,
		SLADueAt:               link.SLADueAt,
		LastError:              "",
		LastSyncedAt:           &lastSynced,
		UpdatedAt:              now,
		RequireNotClosed:       true,
		AllowedStates:          []string{"synced", "failed"},
		ExpectedAttemptVersion: link.AttemptVersion,
	})
	if err != nil {
		return nil, scrubTicketError("ticket pull", err)
	}
	updated := *link
	updated.Status = status
	updated.SyncState = syncState
	updated.RemoteClosed = remoteClosed
	updated.LastError = ""
	updated.LastSyncedAt = &lastSynced
	updated.UpdatedAt = now
	return &updated, nil
}

func proofCommentMarker(proofID string) string {
	return "vulnfrog-proof:" + proofID
}

func buildProofComment(proof models.CaseProof) string {
	return fmt.Sprintf("vulnfrog-proof:%s\nsnapshot_id: %s\npayload_hash: %s\ngovernance_seq: %d\nverified_ms: %d",
		proof.ID, proof.SnapshotID, proof.PayloadHashHex, proof.GovernanceSeq, proof.VerifiedMs)
}

func buildResolutionNote(proof models.CaseProof) string {
	return fmt.Sprintf("Closed by verified remediation proof %s (snapshot %s, governance_seq %d, verified_ms %d)",
		proofCommentMarker(proof.ID), proof.SnapshotID, proof.GovernanceSeq, proof.VerifiedMs)
}

func parseClosureFindings(raw string) ([]models.CaseProofClosureFinding, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if len(raw) > models.MaxProofClosureFindingsJSONBytes {
		return nil, fmt.Errorf("closure findings JSON exceeds %d bytes", models.MaxProofClosureFindingsJSONBytes)
	}
	var findings []models.CaseProofClosureFinding
	if err := json.Unmarshal([]byte(raw), &findings); err != nil {
		return nil, fmt.Errorf("invalid closure findings JSON: %w", err)
	}
	return findings, nil
}

func linkMatchesClosureFinding(link models.TicketLink, cf models.CaseProofClosureFinding) bool {
	if cf.FindingID == "" {
		return false
	}
	cfFirstSeenMs := cf.FirstSeenAt.UnixMilli()
	if cfFirstSeenMs <= 0 {
		return false
	}
	return link.EntityID == cf.FindingID &&
		link.Fingerprint == cf.Fingerprint &&
		link.FindingFirstSeenMs > 0 &&
		link.FindingFirstSeenMs == cfFirstSeenMs
}

func CloseTicketsForProof(ctx context.Context, st store.Store, workspaceID string, c models.Case, proof models.CaseProof, now time.Time) (int, error) {
	if st == nil {
		return 0, errors.New("ticket closure: store is required")
	}
	now = now.UTC()
	closureFindings, err := parseClosureFindings(proof.ClosureFindingsJSON)
	if err != nil {
		return 0, err
	}
	byID := map[string]models.TicketLink{}
	caseLinks, err := st.ListTicketLinksByEntity(ctx, workspaceID, "case", c.ID)
	if err != nil {
		return 0, scrubTicketError("ticket closure", err)
	}
	for _, link := range caseLinks {
		if link.SyncState == "closed" || link.Status == "closed" || link.EntityID != c.ID {
			continue
		}
		byID[link.ID] = link
	}
	for _, cf := range closureFindings {
		if cf.FindingID == "" || cf.FirstSeenAt.IsZero() {
			continue
		}
		findingLinks, listErr := st.ListTicketLinksByEntity(ctx, workspaceID, "finding", cf.FindingID)
		if listErr != nil {
			return 0, scrubTicketError("ticket closure", listErr)
		}
		for _, link := range findingLinks {
			if link.SyncState == "closed" || link.Status == "closed" {
				continue
			}
			if !linkMatchesClosureFinding(link, cf) {
				continue
			}
			byID[link.ID] = link
		}
	}
	ids := make([]string, 0, len(byID))
	for linkID := range byID {
		ids = append(ids, linkID)
	}
	sort.Strings(ids)
	staleCreatingCutoff := now.Add(-store.TicketLinkReservationStaleAfter)
	for _, linkID := range ids {
		link := byID[linkID]
		if link.SyncState != "creating" {
			continue
		}
		if !link.UpdatedAt.After(staleCreatingCutoff) {
			if ferr := st.FinalizeTicketLink(ctx, store.TicketLinkFinalizeParams{
				WorkspaceID:            workspaceID,
				LinkID:                 link.ID,
				ExpectedAttemptVersion: link.AttemptVersion,
				Status:                 defaultString(link.Status, "open"),
				SyncState:              "failed",
				LastError:              "abandoned creation reservation",
				UpdatedAt:              now,
			}); ferr != nil {
				if errors.Is(ferr, store.ErrTicketStaleAttempt) {
					return 0, store.ErrTicketReservationPending
				}
				return 0, scrubTicketError("ticket closure", ferr)
			}
			delete(byID, linkID)
			continue
		}
		return 0, store.ErrTicketReservationPending
	}
	integrations := map[string]*models.TicketIntegration{}
	adapters := map[string]ProviderAdapter{}
	marker := proofCommentMarker(proof.ID)
	staleCutoff := now.Add(-2 * time.Minute)
	closedCount := 0
	for _, linkID := range ids {
		link, exists := byID[linkID]
		if !exists {
			continue
		}
		if strings.TrimSpace(link.ExternalID) == "" {
			continue
		}
		adapter := adapters[link.IntegrationID]
		if adapter == nil {
			integ := integrations[link.IntegrationID]
			if integ == nil {
				loaded, loadErr := st.GetTicketIntegration(ctx, workspaceID, link.IntegrationID)
				if loadErr != nil {
					return closedCount, scrubTicketError("ticket closure", loadErr)
				}
				if loaded == nil {
					return closedCount, errors.New("ticket closure: integration not found")
				}
				if !loaded.Enabled {
					return closedCount, errors.New("ticket closure: integration is disabled")
				}
				integ = loaded
				integrations[link.IntegrationID] = integ
			}
			built, buildErr := newAdapter(*integ)
			if buildErr != nil {
				return closedCount, scrubTicketError("ticket closure", buildErr)
			}
			adapter = built
			adapters[link.IntegrationID] = adapter
		}
		status := defaultString(link.Status, "open")
		if claimErr := st.UpdateTicketLinkSyncState(ctx, store.TicketLinkSyncStateParams{
			WorkspaceID:             workspaceID,
			LinkID:                  link.ID,
			Status:                  status,
			SyncState:               "closing",
			CommentPosted:           link.CommentPosted,
			RemoteClosed:            link.RemoteClosed,
			VerifiedProofID:         link.VerifiedProofID,
			OwnerTag:                link.OwnerTag,
			SLADueAt:                link.SLADueAt,
			LastError:               "",
			LastSyncedAt:            link.LastSyncedAt,
			UpdatedAt:               now,
			AllowedStates:           []string{"synced", "close_pending", "failed"},
			StaleClosingBefore:      &staleCutoff,
			ExpectedAttemptVersion:  link.AttemptVersion,
			IncrementAttemptVersion: true,
		}); claimErr != nil {
			if errors.Is(claimErr, store.ErrConflict) {
				return closedCount, store.ErrTicketReservationPending
			}
			return closedCount, scrubTicketError("ticket closure", claimErr)
		}
		claimVersion := link.AttemptVersion + 1
		link.AttemptVersion = claimVersion
		link.SyncState = "closing"
		rollback := func(commentPosted bool) error {
			rollbackState := "synced"
			verifiedProofID := link.VerifiedProofID
			if commentPosted {
				rollbackState = "close_pending"
				if verifiedProofID == "" {
					verifiedProofID = proof.ID
				}
			}
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := st.UpdateTicketLinkSyncState(rollbackCtx, store.TicketLinkSyncStateParams{
				WorkspaceID:            workspaceID,
				LinkID:                 link.ID,
				Status:                 status,
				SyncState:              rollbackState,
				CommentPosted:          commentPosted,
				RemoteClosed:           link.RemoteClosed,
				VerifiedProofID:        verifiedProofID,
				OwnerTag:               link.OwnerTag,
				SLADueAt:               link.SLADueAt,
				LastError:              "",
				LastSyncedAt:           link.LastSyncedAt,
				UpdatedAt:              now,
				AllowedStates:          []string{"closing"},
				ExpectedAttemptVersion: claimVersion,
			}); err != nil {
				return scrubTicketError("ticket closure rollback", err)
			}
			return nil
		}
		if !link.CommentPosted {
			hasMarker, markerErr := adapter.HasCommentMarker(ctx, link.ExternalID, marker)
			if markerErr != nil {
				return closedCount, errors.Join(scrubTicketError("ticket closure", markerErr), rollback(false))
			}
			if !hasMarker {
				if postErr := adapter.PostComment(ctx, link.ExternalID, buildProofComment(proof)); postErr != nil {
					return closedCount, errors.Join(scrubTicketError("ticket closure", postErr), rollback(false))
				}
			}
			lastSynced := now
			if persistErr := st.UpdateTicketLinkSyncState(ctx, store.TicketLinkSyncStateParams{
				WorkspaceID:            workspaceID,
				LinkID:                 link.ID,
				Status:                 status,
				SyncState:              "closing",
				CommentPosted:          true,
				RemoteClosed:           link.RemoteClosed,
				VerifiedProofID:        proof.ID,
				OwnerTag:               link.OwnerTag,
				SLADueAt:               link.SLADueAt,
				LastError:              "",
				LastSyncedAt:           &lastSynced,
				UpdatedAt:              now,
				AllowedStates:          []string{"closing"},
				ExpectedAttemptVersion: claimVersion,
			}); persistErr != nil {
				return closedCount, errors.Join(scrubTicketError("ticket closure", persistErr), rollback(true))
			}
			link.CommentPosted = true
			link.VerifiedProofID = proof.ID
			link.Status = status
			link.LastSyncedAt = &lastSynced
			link.UpdatedAt = now
		}
		if !link.RemoteClosed {
			if closeErr := adapter.CloseIssue(ctx, link.ExternalID, buildResolutionNote(proof)); closeErr != nil {
				return closedCount, errors.Join(scrubTicketError("ticket closure", closeErr), rollback(link.CommentPosted))
			}
		}
		lastSynced := now
		verifiedProofID := link.VerifiedProofID
		if verifiedProofID == "" {
			verifiedProofID = proof.ID
		}
		if persistErr := st.UpdateTicketLinkSyncState(ctx, store.TicketLinkSyncStateParams{
			WorkspaceID:            workspaceID,
			LinkID:                 link.ID,
			Status:                 "closed",
			SyncState:              "closed",
			CommentPosted:          link.CommentPosted,
			RemoteClosed:           true,
			VerifiedProofID:        verifiedProofID,
			OwnerTag:               link.OwnerTag,
			SLADueAt:               link.SLADueAt,
			LastError:              "",
			LastSyncedAt:           &lastSynced,
			UpdatedAt:              now,
			AllowedStates:          []string{"closing"},
			ExpectedAttemptVersion: claimVersion,
		}); persistErr != nil {
			return closedCount, errors.Join(scrubTicketError("ticket closure", persistErr), rollback(link.CommentPosted))
		}
		link.RemoteClosed = true
		link.Status = "closed"
		link.SyncState = "closed"
		link.VerifiedProofID = verifiedProofID
		link.LastSyncedAt = &lastSynced
		link.UpdatedAt = now
		closedCount++
	}
	return closedCount, nil
}

func DeliverTicketSyncOutboxItem(ctx context.Context, st store.Store, item models.DeliveryOutboxItem) error {
	if st == nil {
		return errors.New("ticket outbox: store is required")
	}
	var payload TicketSyncOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		return scrubTicketError("ticket outbox", err)
	}
	if strings.TrimSpace(payload.CaseID) == "" {
		return errors.New("ticket outbox: case_id is required")
	}
	switch strings.ToLower(strings.TrimSpace(payload.Action)) {
	case "close_verified", "close_proof_verified", "close":
	default:
		return fmt.Errorf("ticket outbox: unsupported action %q", payload.Action)
	}
	c, err := st.GetCase(ctx, item.WorkspaceID, payload.CaseID)
	if err != nil {
		return scrubTicketError("ticket outbox", err)
	}
	if c == nil {
		return errors.New("ticket outbox: case not found")
	}
	proofs, err := st.ListCaseProofs(ctx, item.WorkspaceID, payload.CaseID)
	if err != nil {
		return scrubTicketError("ticket outbox", err)
	}
	if len(proofs) == 0 {
		return nil
	}
	latest := proofs[0]
	if _, err := CloseTicketsForProof(ctx, st, item.WorkspaceID, *c, latest, time.Now().UTC()); err != nil {
		return err
	}
	return nil
}
