package models

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

const (
	DelegationTokenPrefix = "vfg"
	MaxDelegationDepth    = 4
	MaxDelegationTTL      = 15 * time.Minute
	DefaultDelegationTTL  = 5 * time.Minute
	MaxDelegationUses     = 100

	DelegationEventMinted         = "minted"
	DelegationEventConsumed       = "consumed"
	DelegationEventDenied         = "denied"
	DelegationEventRevoked        = "revoked"
	DelegationEventCascadeRevoked = "cascade_revoked"

	DelegationOutcomeAllowed = "allowed"
	DelegationOutcomeDenied  = "denied"
	DelegationOutcomeRevoked = "revoked"
)

type DelegationResourceScope struct {
	HostIDs []string `json:"host_ids,omitempty"`
	CaseIDs []string `json:"case_ids,omitempty"`
}

func (s DelegationResourceScope) IsEmpty() bool {
	return len(s.HostIDs) == 0 && len(s.CaseIDs) == 0
}

func (s DelegationResourceScope) Normalized() DelegationResourceScope {
	normalize := func(ids []string) []string {
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			if id = strings.TrimSpace(id); id != "" {
				out = append(out, id)
			}
		}
		return sortedDedup(out)
	}
	return DelegationResourceScope{HostIDs: normalize(s.HostIDs), CaseIDs: normalize(s.CaseIDs)}
}

func delegationSubset(child, parent []string) bool {
	for _, v := range child {
		if !slices.Contains(parent, v) {
			return false
		}
	}
	return true
}

func (s DelegationResourceScope) IsSubsetOf(parent DelegationResourceScope) bool {
	// Removing a resource filter would widen the set of callable tools.
	subset := func(child, parent []string) bool {
		return len(parent) == 0 || (len(child) != 0 && delegationSubset(child, parent))
	}
	return subset(s.HostIDs, parent.HostIDs) && subset(s.CaseIDs, parent.CaseIDs)
}

func (s DelegationResourceScope) AllowsHost(id string) bool {
	return id != "" && slices.Contains(s.HostIDs, id)
}

func (s DelegationResourceScope) AllowsCase(id string) bool {
	return id != "" && slices.Contains(s.CaseIDs, id)
}

type DelegationAttenuatedScope struct {
	AllowedTools  []string                `json:"allowed_tools"`
	AllowedPerms  []string                `json:"allowed_perms"`
	ResourceScope DelegationResourceScope `json:"resource_scope"`
	Depth         int                     `json:"depth"`
	SingleUse     bool                    `json:"single_use"`
	MaxUses       int                     `json:"max_uses"`
}

type DelegatedGrant struct {
	ID                  string                  `json:"id"`
	WorkspaceID         string                  `json:"workspace_id"`
	RootGrantID         string                  `json:"root_grant_id"`
	ParentGrantID       string                  `json:"parent_grant_id,omitempty"`
	ParentPrincipalID   string                  `json:"parent_principal_id"`
	ParentPrincipalType string                  `json:"parent_principal_type"`
	ChildSubject        string                  `json:"child_subject"`
	Depth               int                     `json:"depth"`
	TokenHash           string                  `json:"-"`
	AllowedTools        []string                `json:"allowed_tools"`
	AllowedPerms        []string                `json:"allowed_perms"`
	ResourceScope       DelegationResourceScope `json:"resource_scope"`
	SingleUse           bool                    `json:"single_use"`
	MaxUses             int                     `json:"max_uses"`
	UseCount            int                     `json:"use_count"`
	ConsumedAt          *time.Time              `json:"consumed_at,omitempty"`
	RevokedAt           *time.Time              `json:"revoked_at,omitempty"`
	RevokedReason       string                  `json:"revoked_reason,omitempty"`
	ExpiresAt           time.Time               `json:"expires_at"`
	CreatedAt           time.Time               `json:"created_at"`
}

func (g DelegatedGrant) AttenuatedScope() DelegationAttenuatedScope {
	return DelegationAttenuatedScope{
		AllowedTools: g.AllowedTools, AllowedPerms: g.AllowedPerms, ResourceScope: g.ResourceScope,
		Depth: g.Depth, SingleUse: g.SingleUse, MaxUses: g.MaxUses,
	}
}

func (g DelegatedGrant) Attenuates(parent DelegatedGrant) bool {
	return delegationSubset(g.AllowedTools, parent.AllowedTools) &&
		delegationSubset(g.AllowedPerms, parent.AllowedPerms) &&
		g.ResourceScope.IsSubsetOf(parent.ResourceScope) &&
		(!parent.SingleUse || (g.SingleUse && g.MaxUses == 1)) && g.MaxUses <= parent.MaxUses
}

func (g DelegatedGrant) DenyReason(now time.Time) string {
	switch {
	case g.RevokedAt != nil:
		return "revoked"
	case !now.Before(g.ExpiresAt):
		return "expired"
	case g.UseCount >= g.MaxUses:
		return "exhausted"
	}
	return ""
}

type DelegatedGrantBinding struct {
	GrantID             string                  `json:"grant_id"`
	WorkspaceID         string                  `json:"workspace_id"`
	RootGrantID         string                  `json:"root_grant_id"`
	ParentGrantID       string                  `json:"parent_grant_id,omitempty"`
	ParentPrincipalID   string                  `json:"parent_principal_id"`
	ParentPrincipalType string                  `json:"parent_principal_type"`
	ChildSubject        string                  `json:"child_subject"`
	Depth               int                     `json:"depth"`
	AllowedTools        []string                `json:"allowed_tools"`
	AllowedPerms        []string                `json:"allowed_perms"`
	ResourceScope       DelegationResourceScope `json:"resource_scope"`
	SingleUse           bool                    `json:"single_use"`
	MaxUses             int                     `json:"max_uses"`
	ExpiresAt           time.Time               `json:"expires_at"`
}

func (g DelegatedGrant) Binding() *DelegatedGrantBinding {
	return &DelegatedGrantBinding{
		GrantID: g.ID, WorkspaceID: g.WorkspaceID, RootGrantID: g.RootGrantID, ParentGrantID: g.ParentGrantID,
		ParentPrincipalID: g.ParentPrincipalID, ParentPrincipalType: g.ParentPrincipalType, ChildSubject: g.ChildSubject,
		Depth: g.Depth, AllowedTools: g.AllowedTools, AllowedPerms: g.AllowedPerms, ResourceScope: g.ResourceScope,
		SingleUse: g.SingleUse, MaxUses: g.MaxUses, ExpiresAt: g.ExpiresAt,
	}
}

type DelegationReceipt struct {
	ID              string                    `json:"id"`
	WorkspaceID     string                    `json:"workspace_id"`
	GrantID         string                    `json:"grant_id"`
	RootGrantID     string                    `json:"root_grant_id"`
	ParentGrantID   string                    `json:"parent_grant_id,omitempty"`
	ParentIdentity  string                    `json:"parent_identity"`
	ChildIdentity   string                    `json:"child_identity"`
	EventType       string                    `json:"event_type"`
	ToolName        string                    `json:"tool_name,omitempty"`
	AttenuatedScope DelegationAttenuatedScope `json:"attenuated_scope"`
	Outcome         string                    `json:"outcome"`
	Reason          string                    `json:"reason,omitempty"`
	GovernanceSeq   int64                     `json:"governance_seq"`
	ReceiptHash     string                    `json:"receipt_hash"`
	CreatedAt       time.Time                 `json:"created_at"`
}

func (s DelegationAttenuatedScope) Normalized() DelegationAttenuatedScope {
	normalize := func(items []string) []string {
		out := make([]string, 0, len(items))
		for _, item := range items {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		return sortedDedup(out)
	}
	return DelegationAttenuatedScope{
		AllowedTools:  normalize(s.AllowedTools),
		AllowedPerms:  normalize(s.AllowedPerms),
		ResourceScope: s.ResourceScope.Normalized(),
		Depth:         s.Depth,
		SingleUse:     s.SingleUse,
		MaxUses:       s.MaxUses,
	}
}

func ComputeDelegationReceiptHash(r DelegationReceipt) string {
	h := sha256.New()
	h.Write([]byte("vulnfrog/delegation-receipt/v1|"))
	var buf [binary.MaxVarintLen64]byte
	writeUint := func(v uint64) {
		n := binary.PutUvarint(buf[:], v)
		h.Write(buf[:n])
	}
	writeInt := func(v int64) {
		n := binary.PutVarint(buf[:], v)
		h.Write(buf[:n])
	}
	writeStr := func(s string) {
		writeUint(uint64(len(s)))
		h.Write([]byte(s))
	}
	writeSlice := func(items []string) {
		writeUint(uint64(len(items)))
		for _, item := range items {
			writeStr(item)
		}
	}
	scope := r.AttenuatedScope.Normalized()
	writeStr(r.ID)
	writeStr(r.WorkspaceID)
	writeStr(r.GrantID)
	writeStr(r.RootGrantID)
	writeStr(r.ParentGrantID)
	writeStr(r.ParentIdentity)
	writeStr(r.ChildIdentity)
	writeStr(r.EventType)
	writeStr(r.ToolName)
	writeSlice(scope.AllowedTools)
	writeSlice(scope.AllowedPerms)
	writeSlice(scope.ResourceScope.HostIDs)
	writeSlice(scope.ResourceScope.CaseIDs)
	writeInt(int64(scope.Depth))
	if scope.SingleUse {
		writeUint(1)
	} else {
		writeUint(0)
	}
	writeInt(int64(scope.MaxUses))
	writeStr(r.Outcome)
	writeStr(r.Reason)
	writeInt(r.GovernanceSeq)
	writeStr(r.CreatedAt.UTC().Format(time.RFC3339Nano))
	return hex.EncodeToString(h.Sum(nil))
}
