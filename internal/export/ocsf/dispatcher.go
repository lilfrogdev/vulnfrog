package ocsf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var ErrSinkDestinationChanged = errors.New("sink destination changed since event was queued")

type OutboxPayload struct {
	SinkID       string          `json:"sink_id"`
	SinkDestHash string          `json:"sink_dest_hash,omitempty"`
	EventJSON    json.RawMessage `json:"event_json"`
}

type preparedEvent struct {
	raw   []byte
	sevID int
	types map[string]struct{}
}

func EnqueueEvents(ctx context.Context, st store.Store, workspaceID string, sinks []models.SIEMExportSink, events []Event, now time.Time) (int, error) {
	if ctx == nil {
		return 0, errors.New("context is required")
	}
	if st == nil {
		return 0, errors.New("store is required")
	}
	if strings.TrimSpace(workspaceID) == "" {
		return 0, errors.New("workspace id is required")
	}
	if len(sinks) == 0 || len(events) == 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	prepared := make([]preparedEvent, 0, len(events))
	for idx, ev := range events {
		if err := ValidateEvent(ev); err != nil {
			return 0, fmt.Errorf("event %d: %w", idx, err)
		}
		raw, err := MarshalDeterministic(ev)
		if err != nil {
			return 0, fmt.Errorf("event %d: %w", idx, err)
		}
		prepared = append(prepared, preparedEvent{
			raw:   raw,
			sevID: ev.SeverityID,
			types: eventTypeTokens(ev),
		})
	}
	inserted := 0
	for _, sink := range sinks {
		if !sink.Enabled {
			continue
		}
		if sink.WorkspaceID != "" && sink.WorkspaceID != workspaceID {
			continue
		}
		if strings.TrimSpace(sink.ID) == "" {
			return inserted, errors.New("enabled sink id is required")
		}
		minSevID := severityIDForMinSeverity(sink.MinSeverity)
		destHash := SinkDestinationHash(sink.Kind, sink.Config)
		for _, pe := range prepared {
			if pe.sevID < minSevID {
				continue
			}
			if !eventMatchesTypes(pe.types, sink.EventTypes) {
				continue
			}
			payload, err := json.Marshal(OutboxPayload{
				SinkID:       sink.ID,
				SinkDestHash: destHash,
				EventJSON:    json.RawMessage(pe.raw),
			})
			if err != nil {
				return inserted, err
			}
			key := dedupeKey(workspaceID, sink.ID, destHash, pe.raw)
			item := models.DeliveryOutboxItem{
				WorkspaceID:   workspaceID,
				Kind:          models.DeliveryKindSIEMExport,
				DedupeKey:     key,
				PayloadJSON:   string(payload),
				Attempts:      0,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			ok, err := st.EnqueueDelivery(ctx, item)
			if err != nil {
				return inserted, truncatedError(err)
			}
			if ok {
				inserted++
			}
		}
	}
	return inserted, nil
}

func DeliverOutboxItem(ctx context.Context, st store.Store, item models.DeliveryOutboxItem) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if st == nil {
		return errors.New("store is required")
	}
	if item.Kind != "" && item.Kind != models.DeliveryKindSIEMExport {
		return fmt.Errorf("unexpected delivery kind %q", item.Kind)
	}
	if strings.TrimSpace(item.WorkspaceID) == "" {
		return errors.New("workspace id is required")
	}
	var payload OutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		return errors.New("outbox payload is not valid json")
	}
	if strings.TrimSpace(payload.SinkID) == "" {
		return errors.New("outbox payload sink_id is required")
	}
	if len(payload.EventJSON) == 0 {
		err := errors.New("outbox payload event_json is required")
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, scrubErrorMessage(err))
		return err
	}
	sink, err := st.GetSIEMSink(ctx, item.WorkspaceID, payload.SinkID)
	if err != nil {
		scrubbed := scrubErrorMessage(err)
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, scrubbed)
		return errors.New(scrubbed)
	}
	if sink == nil {
		err := errors.New("sink not found")
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, err.Error())
		return err
	}
	if sink.WorkspaceID != "" && sink.WorkspaceID != item.WorkspaceID {
		err := errors.New("sink does not belong to workspace")
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, err.Error())
		return err
	}
	if payload.SinkDestHash != "" && SinkDestinationHash(sink.Kind, sink.Config) != payload.SinkDestHash {
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, ErrSinkDestinationChanged.Error())
		return ErrSinkDestinationChanged
	}
	if !sink.Enabled {
		err := errors.New("sink is disabled")
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, err.Error())
		return err
	}
	if err := deliverRawEvent(ctx, *sink, payload.EventJSON); err != nil {
		scrubbed := scrubErrorMessage(err)
		_ = st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, nil, scrubbed)
		return errors.New(scrubbed)
	}
	deliveredAt := time.Now().UTC()
	if err := st.RecordSIEMSinkDelivery(ctx, item.WorkspaceID, payload.SinkID, &deliveredAt, ""); err != nil {
		return truncatedError(err)
	}
	return nil
}
