package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const DomainSeparator = store.GovernanceAuditDomainSeparator

var GenesisPrevHash = store.GovernanceGenesisPrevHash

func ComputeEntryHash(workspaceID string, seq int64, prevHash [32]byte, eventID string, eventTimeMs int64, payloadHash [32]byte) [32]byte {
	return store.ComputeGovernanceEntryHash(workspaceID, seq, prevHash, eventID, eventTimeMs, payloadHash)
}

func TruncateEventTime(ts time.Time) time.Time {
	return ts.UTC().Truncate(time.Millisecond)
}

func NormalizeAndScrubEvent(event models.SecurityLogEvent, now time.Time) models.SecurityLogEvent {
	if event.ID == "" {
		event.ID = id.New("aud")
	}
	if event.Source == "" {
		event.Source = "audit"
	}
	if event.Timestamp.IsZero() {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		event.Timestamp = now
	}
	event.Timestamp = TruncateEventTime(event.Timestamp)
	event.Actor = collectors.ScrubSecrets(event.Actor)
	event.Process = collectors.ScrubSecrets(event.Process)
	event.Message = collectors.ScrubSecrets(event.Message)
	if len(event.Fields) == 0 {
		event.Fields = nil
	} else {
		fields := make(map[string]string, len(event.Fields))
		for k, v := range event.Fields {
			fields[k] = collectors.ScrubSecrets(v)
		}
		event.Fields = fields
	}
	return event
}

type canonicalAuditPayload struct {
	HostID   string            `json:"host_id"`
	Hostname string            `json:"hostname"`
	Source   string            `json:"source"`
	Category string            `json:"category"`
	Severity string            `json:"severity"`
	Actor    string            `json:"actor"`
	SrcIP    string            `json:"src_ip"`
	Process  string            `json:"process"`
	Message  string            `json:"message"`
	Fields   map[string]string `json:"fields"`
}

func CanonicalPayloadJSON(event models.SecurityLogEvent) ([]byte, error) {
	fields := event.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	return json.Marshal(canonicalAuditPayload{
		HostID:   event.HostID,
		Hostname: event.Hostname,
		Source:   event.Source,
		Category: event.Category,
		Severity: string(event.Severity),
		Actor:    event.Actor,
		SrcIP:    event.SrcIP,
		Process:  event.Process,
		Message:  event.Message,
		Fields:   fields,
	})
}

func ComputePayloadHash(event models.SecurityLogEvent) ([32]byte, error) {
	data, err := CanonicalPayloadJSON(event)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

func ParseCheckpoint(raw string) (models.AuditCheckpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint is empty")
	}
	parts := strings.Split(raw, ":")
	var ws, seqPart, hashPart string
	switch len(parts) {
	case 2:
		seqPart, hashPart = parts[0], parts[1]
	case 3:
		ws, seqPart, hashPart = parts[0], parts[1], parts[2]
		if ws == "" {
			return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint workspace id is empty")
		}
	default:
		return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint must be <seq>:<hash> or <workspace_id>:<seq>:<hash>")
	}
	seq, err := strconv.ParseInt(seqPart, 10, 64)
	if err != nil || seq < 1 {
		return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint sequence must be >= 1")
	}
	if len(hashPart) != 64 {
		return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint hash must be 64 hex characters")
	}
	decoded, err := hex.DecodeString(hashPart)
	if err != nil || len(decoded) != 32 {
		return models.AuditCheckpoint{}, fmt.Errorf("audit checkpoint hash is not valid hex")
	}
	return models.AuditCheckpoint{
		WorkspaceID: ws,
		Seq:         seq,
		HeadHash:    strings.ToLower(hashPart),
	}, nil
}

func FormatCheckpoint(cp models.AuditCheckpoint) string {
	if cp.Seq <= 0 || cp.HeadHash == "" {
		return ""
	}
	hash := strings.ToLower(cp.HeadHash)
	if cp.WorkspaceID != "" {
		return fmt.Sprintf("%s:%d:%s", cp.WorkspaceID, cp.Seq, hash)
	}
	return fmt.Sprintf("%d:%s", cp.Seq, hash)
}
