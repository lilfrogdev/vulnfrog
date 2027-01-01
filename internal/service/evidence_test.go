package service_test

import (
	"bufio"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
)

func registryText(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var b strings.Builder
	w := bufio.NewWriter(&b)
	if err := reg.Write(w); err != nil {
		t.Fatalf("write metrics: %v", err)
	}
	return b.String()
}

func activeSensor(captured, dropped, deliveryDropped int64) *models.RuntimeSensorStatus {
	return &models.RuntimeSensorStatus{
		Enabled:         true,
		Active:          true,
		Mode:            models.RuntimeModeCoreEBPF,
		EventsCaptured:  captured,
		EventsDropped:   dropped,
		DeliveryDropped: deliveryDropped,
	}
}

func TestRuntimeOverseerQuietHostSuppressedWithinCadenceDoesNotStall(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	if service.AgentUnchangedSnapshotCeiling >= service.DefaultRuntimeStallThreshold {
		t.Fatalf("stall threshold %s must exceed fast snapshot ceiling %s", service.DefaultRuntimeStallThreshold, service.AgentUnchangedSnapshotCeiling)
	}
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})
	o.ObserveSnapshot("ws", "h1", base, 1000, activeSensor(42, 0, 0))
	for elapsed := 5 * time.Minute; elapsed <= 25*time.Minute; elapsed += 5 * time.Minute {
		o.ObserveHeartbeat("ws", "h1", base.Add(elapsed), 1000+int64(elapsed/time.Second))
	}
	quietAt := base.Add(30*time.Minute - time.Second)
	o.ObserveHeartbeat("ws", "h1", quietAt, 1000+int64((30*time.Minute-time.Second)/time.Second))

	status, ok := o.EvaluateHost("ws", "h1", models.HostStatusOnline, quietAt)
	if !ok {
		t.Fatal("host was not tracked")
	}
	if !status.Active || status.RuntimeStalled || status.RuntimeSustainedDrops {
		t.Fatalf("quiet host status = %+v, want active and healthy", status)
	}
	if status.LastProgressAt == nil || !status.LastProgressAt.Equal(base) {
		t.Fatalf("LastProgressAt = %v, want %s", status.LastProgressAt, base)
	}

	snapAt := base
	conf := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now: quietAt,
		Hosts: []models.Host{{
			ID:               "h1",
			Status:           models.HostStatusOnline,
			LatestSnapshotID: "s1",
			LastSnapshotAt:   &snapAt,
		}},
		RuntimeOverseer: map[string]models.HostRuntimeOverseerStatus{"h1": status},
	})
	if conf.Level != models.EvidenceLevelHigh || conf.RuntimeStalledHosts != 0 || len(conf.Reasons) != 0 {
		t.Fatalf("quiet confidence = %+v, want high without reasons", conf)
	}
}

func TestRuntimeOverseerDetectsWedgedSensorStallAndDegradesEvidence(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})

	o.ObserveSnapshot("ws", "h1", base, 100, activeSensor(10, 0, 0))
	for i := 1; i <= 8; i++ {
		o.ObserveSnapshot("ws", "h1", base.Add(time.Duration(i)*5*time.Minute), 100, activeSensor(10, 0, 0))
	}
	o.ObserveSnapshot("ws", "h2", base, 200, activeSensor(5, 0, 0))
	o.ObserveHeartbeat("ws", "h2", base.Add(10*time.Minute), 800)
	o.ObserveSnapshot("ws", "h3", base, 300, activeSensor(1, 0, 0))
	o.ObserveSnapshot("ws", "h3", base.Add(39*time.Minute), 300, activeSensor(2, 0, 0))

	now := base.Add(40 * time.Minute)
	st1, ok := o.EvaluateHost("ws", "h1", models.HostStatusOnline, now)
	if !ok || !st1.RuntimeStalled || st1.Reason == "" {
		t.Fatalf("flat snapshot host status = %+v ok=%v, want stalled with reason", st1, ok)
	}
	if st1.LastProgressAt == nil || !st1.LastProgressAt.Equal(base) {
		t.Fatalf("stalled LastProgressAt = %v, want %s", st1.LastProgressAt, base)
	}
	st2, _ := o.EvaluateHost("ws", "h2", models.HostStatusOnline, now)
	if !st2.RuntimeStalled {
		t.Fatalf("heartbeat-only silence status = %+v, want stalled", st2)
	}
	st3, _ := o.EvaluateHost("ws", "h3", models.HostStatusOnline, now)
	if st3.RuntimeStalled {
		t.Fatalf("progressing host status = %+v, want not stalled", st3)
	}

	recent := now
	hosts := []models.Host{
		{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent},
		{ID: "h3", LatestSnapshotID: "s3", LastSnapshotAt: &recent},
	}
	degraded := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:             now,
		Hosts:           hosts,
		RuntimeOverseer: map[string]models.HostRuntimeOverseerStatus{"h1": st1, "h3": st3},
	})
	if degraded.Level != models.EvidenceLevelDegraded || degraded.RuntimeStalledHosts != 1 {
		t.Fatalf("mixed confidence = %+v, want degraded with 1 stalled host", degraded)
	}
	if !strings.Contains(strings.Join(degraded.Reasons, "; "), "1 host has stalled runtime sensor") {
		t.Fatalf("mixed reasons = %v, want stalled reason", degraded.Reasons)
	}

	low := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:             now,
		Hosts:           hosts[:1],
		RuntimeOverseer: map[string]models.HostRuntimeOverseerStatus{"h1": st1},
	})
	if low.Level != models.EvidenceLevelLow || low.RuntimeStalledHosts != 1 {
		t.Fatalf("all-stalled confidence = %+v, want low", low)
	}
}

func TestRuntimeOverseerDropBurstSustainedWindowsAndSteadyRecovery(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})

	o.ObserveSnapshot("ws", "burst", base, 10, activeSensor(10, 0, 0))
	o.ObserveSnapshot("ws", "burst", base.Add(time.Minute), 10, activeSensor(20, 100, 0))
	st, _ := o.EvaluateHost("ws", "burst", models.HostStatusOnline, base.Add(time.Minute))
	if !st.RuntimeSustainedDrops || st.SustainedDropWindows != 1 || st.LastEventsDroppedDelta != 100 || st.Reason == "" {
		t.Fatalf("burst status = %+v, want sustained burst", st)
	}
	o.ObserveSnapshot("ws", "burst", base.Add(2*time.Minute), 10, activeSensor(30, 100, 0))
	st, _ = o.EvaluateHost("ws", "burst", models.HostStatusOnline, base.Add(2*time.Minute))
	if st.RuntimeSustainedDrops || st.SustainedDropWindows != 0 || st.LastEventsDroppedDelta != 0 || st.Reason != "" {
		t.Fatalf("steady status after burst = %+v, want cleared", st)
	}

	o.ObserveSnapshot("ws", "multi", base, 10, activeSensor(1, 0, 0))
	o.ObserveSnapshot("ws", "multi", base.Add(time.Minute), 10, activeSensor(2, 5, 0))
	st, _ = o.EvaluateHost("ws", "multi", models.HostStatusOnline, base.Add(time.Minute))
	if st.RuntimeSustainedDrops || st.SustainedDropWindows != 1 {
		t.Fatalf("first drop window status = %+v, want pending", st)
	}
	o.ObserveSnapshot("ws", "multi", base.Add(2*time.Minute), 10, activeSensor(3, 10, 0))
	st, _ = o.EvaluateHost("ws", "multi", models.HostStatusOnline, base.Add(2*time.Minute))
	if !st.RuntimeSustainedDrops || st.SustainedDropWindows != 2 {
		t.Fatalf("second drop window status = %+v, want sustained", st)
	}
	o.ObserveSnapshot("ws", "multi", base.Add(3*time.Minute), 10, activeSensor(4, 10, 0))
	st, _ = o.EvaluateHost("ws", "multi", models.HostStatusOnline, base.Add(3*time.Minute))
	if st.RuntimeSustainedDrops || st.SustainedDropWindows != 0 {
		t.Fatalf("collected historical drops status = %+v, want steady", st)
	}

	o.ObserveSnapshot("ws", "initial_capture", base, 10, activeSensor(0, 150, 0))
	st, _ = o.EvaluateHost("ws", "initial_capture", models.HostStatusOnline, base)
	if !st.RuntimeSustainedDrops {
		t.Fatalf("initial capture burst status = %+v, want sustained", st)
	}
	o.ObserveSnapshot("ws", "initial_delivery", base, 10, activeSensor(0, 0, 100))
	st, _ = o.EvaluateHost("ws", "initial_delivery", models.HostStatusOnline, base)
	if !st.RuntimeSustainedDrops {
		t.Fatalf("initial delivery burst status = %+v, want sustained", st)
	}
	o.ObserveSnapshot("ws", "delivery_burst", base, 10, activeSensor(1, 0, 0))
	o.ObserveSnapshot("ws", "delivery_burst", base.Add(time.Minute), 10, activeSensor(2, 0, 100))
	st, _ = o.EvaluateHost("ws", "delivery_burst", models.HostStatusOnline, base.Add(time.Minute))
	if !st.RuntimeSustainedDrops || st.LastDeliveryDroppedDelta != 100 {
		t.Fatalf("delivery delta burst status = %+v, want sustained", st)
	}
}

func TestEvidenceConfidenceRuntimeDropRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0)
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})
	in := service.EvidenceInput{
		Hosts:     []models.Host{{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &now}},
		Snapshots: map[string]*models.Snapshot{"h1": {}},
	}
	for i, tc := range []struct {
		window            string
		capture, delivery int64
		level             string
	}{
		{"sustained with zero baseline deltas", 100, 0, models.EvidenceLevelLow},
		{"clean after burst", 100, 0, models.EvidenceLevelHigh},
		{"capture delta", 101, 0, models.EvidenceLevelDegraded},
		{"clean after capture loss", 101, 0, models.EvidenceLevelHigh},
		{"delivery delta", 101, 1, models.EvidenceLevelDegraded},
		{"clean after delivery loss", 101, 1, models.EvidenceLevelHigh},
		{"still clean", 101, 1, models.EvidenceLevelHigh},
	} {
		in.Now = now.Add(time.Duration(i) * time.Minute)
		sensor := activeSensor(int64(i+1), tc.capture, tc.delivery)
		in.Snapshots["h1"].CollectedAt = in.Now
		in.Snapshots["h1"].Facts.RuntimeSensor = sensor
		o.ObserveSnapshot("ws", "h1", in.Now, 100+int64(i)*60, sensor)
		in.RuntimeOverseer = o.SnapshotWorkspace("ws", in.Hosts, in.Now)
		got := service.ComputeEvidenceConfidence(in)
		dropped := slices.Contains(got.Reasons, "runtime telemetry dropped events")
		if got.Level != tc.level || dropped != (tc.level != models.EvidenceLevelHigh) ||
			got.RuntimeCaptureDropped != tc.capture || got.RuntimeDeliveryDropped != tc.delivery {
			t.Errorf("%s: confidence = %+v, want %s with totals %d/%d", tc.window, got, tc.level, tc.capture, tc.delivery)
		}
	}
}

func TestEvidenceConfidenceRuntimeDropSnapshotFallback(t *testing.T) {
	now := time.Unix(1700000000, 0)
	in := service.EvidenceInput{
		Now: now,
		Hosts: []models.Host{
			{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &now},
			{ID: "h2", LatestSnapshotID: "s2", LastSnapshotAt: &now},
		},
		Snapshots: map[string]*models.Snapshot{
			"h1": {CollectedAt: now, Facts: models.SnapshotFacts{RuntimeSensor: activeSensor(10, 0, 2)}},
		},
	}
	for _, overseer := range []map[string]models.HostRuntimeOverseerStatus{nil, {"h2": {Active: true}}} {
		in.RuntimeOverseer = overseer
		got := service.ComputeEvidenceConfidence(in)
		if got.Level != models.EvidenceLevelDegraded || got.RuntimeDeliveryDropped != 2 ||
			!slices.Contains(got.Reasons, "runtime telemetry dropped events") {
			t.Errorf("overseer %v: confidence = %+v, want snapshot fallback for h1", overseer, got)
		}
	}
}

func TestRuntimeOverseerCounterResetAndAgentRestartClean(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	reg := metrics.NewRegistry()
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{}, reg)

	o.ObserveSnapshot("ws", "restart", base, 100, activeSensor(500, 10, 5))
	o.ObserveSnapshot("ws", "restart", base.Add(time.Minute), 160, activeSensor(600, 12, 5))
	o.ObserveSnapshot("ws", "restart", base.Add(2*time.Minute), 5, activeSensor(20, 0, 0))
	at := base.Add(2 * time.Minute)
	st, _ := o.EvaluateHost("ws", "restart", models.HostStatusOnline, at.Add(time.Minute))
	if st.CounterResets != 1 || st.LastResetAt == nil || !st.LastResetAt.Equal(at) {
		t.Fatalf("restart reset status = %+v, want one reset at %s", st, at)
	}
	if st.LastEventsCapturedDelta != 0 || st.LastEventsDroppedDelta != 0 || st.LastDeliveryDroppedDelta != 0 || st.RuntimeSustainedDrops || st.RuntimeStalled {
		t.Fatalf("restart reset produced false signal: %+v", st)
	}
	if st.LastProgressAt == nil || !st.LastProgressAt.Equal(at) {
		t.Fatalf("reset LastProgressAt = %v, want %s", st.LastProgressAt, at)
	}
	st, _ = o.EvaluateHost("ws", "restart", models.HostStatusOnline, at.Add(40*time.Minute))
	if !st.RuntimeStalled {
		t.Fatalf("stall after reset grace status = %+v, want stalled", st)
	}

	o.ObserveSnapshot("ws", "counters", base, 100, activeSensor(500, 90, 5))
	o.ObserveSnapshot("ws", "counters", base.Add(time.Minute), 160, activeSensor(100, 2, 1))
	cntAt := base.Add(time.Minute)
	st, _ = o.EvaluateHost("ws", "counters", models.HostStatusOnline, cntAt.Add(10*time.Minute))
	if st.CounterResets != 1 || st.LastEventsCapturedDelta != 0 || st.LastEventsDroppedDelta != 0 || st.LastDeliveryDroppedDelta != 0 {
		t.Fatalf("counter decrease reset status = %+v, want clean baseline", st)
	}
	if st.RuntimeStalled || st.RuntimeSustainedDrops {
		t.Fatalf("counter decrease reset flagged status = %+v", st)
	}

	o.ObserveSnapshot("ws", "postburst", base, 100, activeSensor(500, 300, 0))
	o.ObserveSnapshot("ws", "postburst", base.Add(time.Minute), 5, activeSensor(0, 150, 0))
	postAt := base.Add(time.Minute)
	st, _ = o.EvaluateHost("ws", "postburst", models.HostStatusOnline, postAt)
	if st.CounterResets != 1 || !st.RuntimeSustainedDrops || st.SustainedDropWindows != 1 || st.LastEventsDroppedDelta != 0 {
		t.Fatalf("post-reset burst status = %+v, want post-reset burst only", st)
	}

	o.ObserveSnapshot("ws", "hb", base, 100, activeSensor(500, 0, 0))
	o.ObserveSnapshot("ws", "hb", base.Add(time.Minute), 160, activeSensor(600, 0, 0))
	hbAt := base.Add(2 * time.Minute)
	o.ObserveHeartbeat("ws", "hb", hbAt, 50)
	st, _ = o.EvaluateHost("ws", "hb", models.HostStatusOnline, hbAt.Add(10*time.Minute))
	if st.CounterResets != 1 || st.LastResetAt == nil || !st.LastResetAt.Equal(hbAt) || st.RuntimeStalled || st.RuntimeSustainedDrops {
		t.Fatalf("heartbeat restart status = %+v, want clean reset", st)
	}
	o.ObserveSnapshot("ws", "hb", hbAt.Add(time.Minute), 110, activeSensor(10, 0, 0))
	st, _ = o.EvaluateHost("ws", "hb", models.HostStatusOnline, hbAt.Add(time.Minute))
	if st.CounterResets != 1 || st.LastEventsCapturedDelta != 0 || st.EventsCaptured != 10 || st.RuntimeStalled || st.RuntimeSustainedDrops {
		t.Fatalf("post-heartbeat snapshot status = %+v, want clean post-restart baseline", st)
	}

	// Zero-uptime restart heartbeat and startup snapshot must reset once and preserve post-restart burst.
	o.ObserveSnapshot("ws", "zero", base, 0, activeSensor(500, 0, 0))
	u600 := int64(600)
	o.ObserveHeartbeatOptionalUptime("ws", "zero", base.Add(time.Minute), &u600)
	u0 := int64(0)
	o.ObserveHeartbeatOptionalUptime("ws", "zero", base.Add(2*time.Minute), &u0)
	o.ObserveSnapshot("ws", "zero", base.Add(2*time.Minute), 0, activeSensor(10, 150, 0))
	u60 := int64(60)
	o.ObserveHeartbeatOptionalUptime("ws", "zero", base.Add(3*time.Minute), &u60)
	st, _ = o.EvaluateHost("ws", "zero", models.HostStatusOnline, base.Add(3*time.Minute))
	if st.CounterResets != 1 || !st.RuntimeSustainedDrops || st.EventsCaptured != 10 {
		t.Fatalf("zero-uptime restart status = %+v, want single reset with preserved burst", st)
	}

	// Startup snapshot arriving before startup heartbeat must not double-reset.
	o.ObserveSnapshot("ws", "race", base, 0, activeSensor(500, 0, 0))
	o.ObserveHeartbeatOptionalUptime("ws", "race", base.Add(time.Minute), &u600)
	o.ObserveSnapshot("ws", "race", base.Add(2*time.Minute), 0, activeSensor(10, 150, 0))
	o.ObserveHeartbeatOptionalUptime("ws", "race", base.Add(3*time.Minute), &u60)
	st, _ = o.EvaluateHost("ws", "race", models.HostStatusOnline, base.Add(3*time.Minute))
	if st.CounterResets != 1 || !st.RuntimeSustainedDrops || st.EventsCaptured != 10 {
		t.Fatalf("snapshot-before-heartbeat restart status = %+v, want single reset with preserved burst", st)
	}

	// Host without an active sensor must not record counter resets on heartbeat uptime drops.
	o.ObserveHeartbeatOptionalUptime("ws", "nosensor", base, &u600)
	o.ObserveHeartbeatOptionalUptime("ws", "nosensor", base.Add(time.Minute), &u60)
	o.ObserveSnapshot("ws", "nosensor", base.Add(2*time.Minute), 0, activeSensor(50, 5, 0))
	st, _ = o.EvaluateHost("ws", "nosensor", models.HostStatusOnline, base.Add(2*time.Minute))
	if st.CounterResets != 0 || st.SustainedDropWindows != 0 || st.LastEventsDroppedDelta != 0 {
		t.Fatalf("nosensor host status = %+v, want zero resets and clean initial baseline", st)
	}

	body := registryText(t, reg)
	if !strings.Contains(body, `vulnfrog_runtime_overseer_events_total{signal="counter_reset"} 6`) {
		t.Fatalf("metrics missing six counter_reset signals:\n%s", body)
	}
	if !strings.Contains(body, `vulnfrog_runtime_overseer_events_total{signal="stalled"} 1`) {
		t.Fatalf("metrics missing single stalled transition:\n%s", body)
	}
}

func TestRuntimeOverseerInactiveSensorDoesNotStall(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})

	o.ObserveSnapshot("ws", "disabled", base, 100, &models.RuntimeSensorStatus{Enabled: false, Active: false})
	st, ok := o.EvaluateHost("ws", "disabled", models.HostStatusOnline, base.Add(2*time.Hour))
	if !ok || st.Active || st.RuntimeStalled || st.Reason != "" {
		t.Fatalf("disabled sensor status = %+v ok=%v, want inactive", st, ok)
	}
	o.ObserveSnapshot("ws", "nil", base, 100, nil)
	st, _ = o.EvaluateHost("ws", "nil", models.HostStatusOnline, base.Add(2*time.Hour))
	if st.Active || st.RuntimeStalled {
		t.Fatalf("nil sensor status = %+v, want inactive", st)
	}

	o.ObserveSnapshot("ws", "wedged", base, 100, activeSensor(10, 0, 0))
	st, _ = o.EvaluateHost("ws", "wedged", models.HostStatusOnline, base.Add(40*time.Minute))
	if !st.RuntimeStalled {
		t.Fatalf("pre-inactive status = %+v, want stalled", st)
	}
	o.ObserveSnapshot("ws", "wedged", base.Add(41*time.Minute), 100, &models.RuntimeSensorStatus{Enabled: true, Active: false, EventsCaptured: 10})
	st, _ = o.EvaluateHost("ws", "wedged", models.HostStatusOnline, base.Add(2*time.Hour))
	if st.Active || st.RuntimeStalled || st.RuntimeSustainedDrops || st.SustainedDropWindows != 0 {
		t.Fatalf("deactivated sensor status = %+v, want cleared", st)
	}

	o.ObserveSnapshot("ws", "offline", base, 100, activeSensor(10, 0, 0))
	st, _ = o.EvaluateHost("ws", "offline", models.HostStatusOffline, base.Add(time.Hour))
	if st.RuntimeStalled {
		t.Fatalf("offline host status = %+v, want not stalled", st)
	}
}

func TestRuntimeOverseerSnapshotWorkspaceGaugesAndDeleteHost(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	reg := metrics.NewRegistry()
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{}, reg)
	o.ObserveSnapshot("ws", "h1", base, 10, activeSensor(1, 0, 0))
	o.ObserveSnapshot("ws", "h2", base, 10, activeSensor(1, 0, 0))
	later := base.Add(40 * time.Minute)
	o.ObserveSnapshot("ws", "h2", later, 10, activeSensor(2, 150, 0))

	hosts := []models.Host{{ID: "h1", Status: models.HostStatusOnline}, {ID: "h2", Status: models.HostStatusOnline}}
	snap := o.SnapshotWorkspace("ws", hosts, later)
	if len(snap) != 2 || !snap["h1"].RuntimeStalled || !snap["h2"].RuntimeSustainedDrops || snap["h2"].RuntimeStalled {
		t.Fatalf("workspace snapshot = %+v", snap)
	}
	body := registryText(t, reg)
	for _, want := range []string{
		"vulnfrog_runtime_overseer_stalled_hosts 1",
		"vulnfrog_runtime_overseer_sustained_drop_hosts 1",
		`vulnfrog_runtime_overseer_events_total{signal="stalled"} 1`,
		`vulnfrog_runtime_overseer_events_total{signal="sustained_drops"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}
	o.SnapshotWorkspace("ws", hosts, later)
	body = registryText(t, reg)
	if !strings.Contains(body, `vulnfrog_runtime_overseer_events_total{signal="stalled"} 1`) {
		t.Fatalf("repeated evaluation double-counted stall:\n%s", body)
	}
	// Subset or other-workspace reads must not overwrite global gauges.
	o.SnapshotWorkspace("ws", []models.Host{{ID: "h2", Status: models.HostStatusOnline}}, later)
	o.SnapshotWorkspace("ws_other", nil, later)
	body = registryText(t, reg)
	if !strings.Contains(body, "vulnfrog_runtime_overseer_stalled_hosts 1") || !strings.Contains(body, "vulnfrog_runtime_overseer_sustained_drop_hosts 1") {
		t.Fatalf("filtered/other workspace read clobbered global gauges:\n%s", body)
	}

	o.DeleteHost("ws", "h1")
	if _, ok := o.EvaluateHost("ws", "h1", models.HostStatusOnline, later); ok {
		t.Fatal("deleted host still tracked")
	}
	snap = o.SnapshotWorkspace("ws", hosts, later)
	if _, ok := snap["h1"]; ok || len(snap) != 1 {
		t.Fatalf("snapshot after delete = %+v, want only h2", snap)
	}
	body = registryText(t, reg)
	if !strings.Contains(body, "vulnfrog_runtime_overseer_stalled_hosts 0") || !strings.Contains(body, "vulnfrog_runtime_overseer_sustained_drop_hosts 1") {
		t.Fatalf("gauges after delete stale:\n%s", body)
	}
	o.DeleteWorkspace("ws")
	body = registryText(t, reg)
	if !strings.Contains(body, "vulnfrog_runtime_overseer_sustained_drop_hosts 0") {
		t.Fatalf("gauges after workspace delete stale:\n%s", body)
	}
}

func TestRuntimeOverseerClockIsolationRetryAndPostRestartBurst(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	reg := metrics.NewRegistry()
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{}, reg)

	// Delayed snapshot from another host or future snapshot from another workspace must not alter h1 stall state.
	o.ObserveSnapshot("ws_a", "h1", base, 0, activeSensor(10, 0, 0))
	stalledAt := base.Add(40 * time.Minute)
	st, _ := o.EvaluateHost("ws_a", "h1", models.HostStatusOnline, stalledAt)
	if !st.RuntimeStalled {
		t.Fatalf("h1 expected stalled: %+v", st)
	}
	o.ObserveSnapshot("ws_b", "h_delayed", base.Add(20*time.Minute), 0, activeSensor(5, 0, 0))
	o.ObserveSnapshot("ws_c", "h_future", base.Add(3*time.Hour), 0, activeSensor(5, 0, 0))
	body := registryText(t, reg)
	if !strings.Contains(body, "vulnfrog_runtime_overseer_stalled_hosts 1") || !strings.Contains(body, `vulnfrog_runtime_overseer_events_total{signal="stalled"} 1`) {
		t.Fatalf("cross-host snapshot timestamps corrupted global stall metrics:\n%s", body)
	}

	// Retried duplicate snapshot must not clear sustained drops.
	o.ObserveSnapshot("ws_a", "h_retry", base, 0, activeSensor(10, 0, 0))
	burstAt := base.Add(time.Minute)
	o.ObserveSnapshot("ws_a", "h_retry", burstAt, 0, activeSensor(20, 150, 0))
	o.ObserveSnapshot("ws_a", "h_retry", burstAt, 0, activeSensor(20, 150, 0))
	st, _ = o.EvaluateHost("ws_a", "h_retry", models.HostStatusOnline, burstAt)
	if !st.RuntimeSustainedDrops {
		t.Fatalf("retried duplicate snapshot cleared sustained drops: %+v", st)
	}

	// Snapshot-before-heartbeat with post-restart counters >= old baseline preserves post-restart burst.
	o.ObserveSnapshot("ws_a", "h_ge", base, 0, activeSensor(10, 0, 0))
	u600 := int64(600)
	o.ObserveHeartbeatOptionalUptime("ws_a", "h_ge", base.Add(time.Minute), &u600)
	o.ObserveSnapshot("ws_a", "h_ge", base.Add(2*time.Minute), 0, activeSensor(25, 150, 0))
	u60 := int64(60)
	o.ObserveHeartbeatOptionalUptime("ws_a", "h_ge", base.Add(3*time.Minute), &u60)
	st, _ = o.EvaluateHost("ws_a", "h_ge", models.HostStatusOnline, base.Add(3*time.Minute))
	if st.CounterResets != 1 || !st.RuntimeSustainedDrops || st.EventsCaptured != 25 {
		t.Fatalf("snapshot-before-heartbeat >= baseline lost burst: %+v", st)
	}
}

func TestEvidenceConfidenceHeartbeatOnlyOverseerKeepsSnapshotDropFallback(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	o := service.NewRuntimeWatchdogOverseer(service.RuntimeOverseerConfig{})
	o.ObserveHeartbeat("ws", "h1", now, 100)
	hosts := []models.Host{{ID: "h1", Status: models.HostStatusOnline, LatestSnapshotID: "s1", LastSnapshotAt: &now}}
	snap := map[string]*models.Snapshot{
		"h1": {CollectedAt: now, Facts: models.SnapshotFacts{RuntimeSensor: activeSensor(10, 500, 0)}},
	}
	got := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:             now,
		Hosts:           hosts,
		Snapshots:       snap,
		RuntimeOverseer: o.SnapshotWorkspace("ws", hosts, now),
	})
	if got.Level != models.EvidenceLevelDegraded || !strings.Contains(strings.Join(got.Reasons, "; "), "runtime telemetry dropped events") {
		t.Fatalf("heartbeat-only overseer dropped snapshot fallback: %+v", got)
	}
	o.ObserveSnapshot("ws", "h1", now.Add(time.Minute), 160, activeSensor(20, 500, 0))
	o.ObserveSnapshot("ws", "h1", now.Add(2*time.Minute), 220, activeSensor(30, 500, 0))
	snap["h1"] = &models.Snapshot{CollectedAt: now.Add(2 * time.Minute), Facts: models.SnapshotFacts{RuntimeSensor: activeSensor(30, 500, 0)}}
	recovered := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:             now.Add(2 * time.Minute),
		Hosts:           hosts,
		Snapshots:       snap,
		RuntimeOverseer: o.SnapshotWorkspace("ws", hosts, now.Add(2*time.Minute)),
	})
	if recovered.Level != models.EvidenceLevelHigh || len(recovered.Reasons) != 0 {
		t.Fatalf("did not recover after clean snapshots: %+v", recovered)
	}
}
