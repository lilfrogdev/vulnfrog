package ebpf

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestEBPFBaselineWorkloadIdentity(t *testing.T) {
	for _, tc := range []struct{ comm, exe, want string }{
		{"python3", "/usr/local/../bin/python3 (deleted)", "host:python3:/usr/bin/python3"},
		{"apache2", "", "host:apache2"},
		{"worker-1234", "/app//bin", "host:worker:/app/bin"},
		{"worker[891]", "", "host:worker"},
		{"worker12345", "", "host:worker"},
	} {
		key, scope := NormalizeWorkloadKey(&models.RuntimeEvent{Comm: tc.comm, Exe: tc.exe, ContainerID: "host"})
		if key != tc.want || scope != "host" {
			t.Errorf("workload %q %q, want %q host", key, scope, tc.want)
		}
	}
	evt := models.RuntimeEvent{Comm: "worker-784", Exe: "/opt/bin/worker", ContainerID: strings.Repeat("f", 64)}
	if key, scope := NormalizeWorkloadKey(&evt); key != "container:proc/worker:/opt/bin/worker" || scope != "container" {
		t.Fatalf("unexpected fallback %q %q", key, scope)
	}
	evt.ContainerName, evt.PodNamespace = "worker-"+evt.ContainerID, "Production"
	var first string
	for i, pod := range []string{"task-runner-66fd7c658c-rt9df", "task-runner-845d5c667b-jkmnp", "task-runner-7", "task-runner-0", "task-runner-29487501-tk2fl"} {
		evt.PodName = pod
		if i == 0 {
			evt.ImageDigest = "sha256:" + strings.Repeat("a", 64)
		} else {
			evt.ImageDigest = "registry.example/worker@sha256:" + strings.Repeat(fmt.Sprint(i), 64)
		}
		key, scope := NormalizeWorkloadKey(&evt)
		if scope != "k8s:production" || !strings.Contains(key, "task-runner") || strings.Contains(key, evt.ContainerID) || strings.Contains(key, "sha256") || i > 0 && key != first {
			t.Errorf("unstable workload %q %q for %s, previous %q", key, scope, pod, first)
		}
		first = key
	}
	if key, _ := NormalizeWorkloadKey(&models.RuntimeEvent{ContainerName: "api-https"}); !strings.Contains(key, "api-https") {
		t.Errorf("non-volatile service suffix stripped: %q", key)
	}
	evt = models.RuntimeEvent{Comm: "job\x00\n TOKEN=veryprivate", Exe: "/bin/" + strings.Repeat("界", 120) + "\xff"}
	key, _ := NormalizeWorkloadKey(&evt)
	if !utf8.ValidString(key) || len(key) > models.MaxEBPFBaselineFieldBytes || strings.ContainsAny(key, "\x00\n") || strings.Contains(key, "veryprivate") {
		t.Fatalf("unsafe key %q", key)
	}
}

func TestEBPFBaselineDestScopes(t *testing.T) {
	for ip, want := range map[string]string{
		"127.0.0.1": "loopback", "::1": "loopback", "::ffff:192.168.1.1": "private", "fd00::1": "private",
		"fe80::1%eth0": "link_local", "169.254.12.2": "link_local", "8.8.8.8": "public", "2606:4700:4700::1111": "public", "[2606:4700:4700::1111]": "public", "[::1]": "loopback",
		"invalid": "unknown", "0.0.0.0": "unknown", "100.64.0.1": "unknown",
	} {
		if got := ClassifyDestScope(ip); got != want {
			t.Errorf("classify %q = %q, want %q", ip, got, want)
		}
	}
}

func TestEBPFBaselineLearningBoundsAndPoison(t *testing.T) {
	cfg := BaselineConfig{MinObservations: 3, MinLearningWindow: time.Hour, MaxProcessEntries: 2, MaxEgressEntries: 1}
	start := time.Unix(1770000000, 10).UTC()
	evt := models.RuntimeEvent{HostID: "host", Kind: models.RuntimeKindExec, Comm: "z", Exe: "/bin/z", ContainerName: "app"}
	observe := func(b *models.EBPFBaseline, at time.Time, matches ...DetectionMatch) *models.EBPFBaseline {
		t.Helper()
		before := CloneEBPFBaseline(b)
		r := EvaluateBaselineProfile(b, &evt, "init", matches, cfg, at)
		if !reflect.DeepEqual(before, b) || r.Deviation != nil || r.SuppressedPrimary || len(r.SuppressedRuleIDs) != 0 || !r.ProfileModified {
			t.Fatalf("learning side effect: %+v", r)
		}
		return r.Profile
	}
	b := observe(nil, start.Add(time.Minute))
	b = observe(b, start)
	evt.Comm = "a"
	b = observe(b, start.Add(time.Minute))
	if b.Status != models.EBPFBaselineStatusLearning || CanPromoteEBPFBaseline(b, cfg) == nil || len(b.Processes) != 2 ||
		b.Processes[0].Comm != "a" || b.Processes[1].Count != 2 || !b.Processes[1].FirstSeenAt.Equal(start) || !b.Processes[1].LastSeenAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("learning failed: %+v", b)
	}
	evt.Comm = "x"
	b = observe(b, start.Add(time.Hour), DetectionMatch{RuleID: RuleAgenticReconBurst})
	if !b.ProcessesTruncated || len(b.Processes) != 2 || b.Processes[1].Comm != "z" || b.ObservationCount != 4 || b.ObservedSpan() != time.Hour || CanPromoteEBPFBaseline(b, cfg) != nil {
		t.Fatalf("candidate threshold or truncation: %+v", b)
	}
	evt.Kind, evt.DestIP, evt.DestPort = models.RuntimeKindNetConnect, "8.8.8.8", 80
	b = observe(b, start.Add(2*time.Hour))
	evt.DestPort = 443
	b = observe(b, start.Add(3*time.Hour))
	if !b.EgressTruncated || len(b.Egress) != 1 || b.Egress[0].DstPort != 80 || b.Status != models.EBPFBaselineStatusCandidate {
		t.Fatalf("candidate drift: %+v", b)
	}
	now := start.Add(4 * time.Hour)
	r := EvaluateBaselineProfile(b, &evt, "init", []DetectionMatch{{RuleID: RuleSuspiciousOutbound}, {RuleID: "TOKEN=private", Severity: models.SeverityCritical}}, cfg, now)
	p := r.Profile
	if !r.PoisonedEvent || !r.ProfileModified || !p.Poisoned || p.CriticalAlertCount != 1 || p.LastCriticalAlertAt == nil || !p.LastCriticalAlertAt.Equal(now) ||
		strings.Contains(p.PoisonedReason, "private") || p.Status != models.EBPFBaselineStatusLearning || p.ObservationCount != b.ObservationCount || !reflect.DeepEqual(b.Egress, p.Egress) {
		t.Fatalf("poisoning failed: %+v", p)
	}
	p = observe(p, now.Add(time.Hour))
	if p.Status != models.EBPFBaselineStatusLearning || CanPromoteEBPFBaseline(p, cfg) == nil {
		t.Fatal("clean event removed poison")
	}
	evt.Kind, evt.FilePath, evt.OpenFlags = models.RuntimeKindFileOpen, "/etc/ld.so.preload", 1
	if got := observe(p, now.Add(2*time.Hour)); got.CriticalAlertCount != 2 || got.PoisonedReason != RulePreloadWrite {
		t.Fatalf("preload write was not counted: %+v", got)
	}
}

func TestEBPFBaselineProcessDriftAndParent(t *testing.T) {
	now := time.Unix(1770000000, 0).UTC()
	evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "server", Exe: "/bin/server", UID: 42, ContainerName: "api"}
	cfg := BaselineConfig{}
	b := EvaluateBaselineProfile(nil, &evt, "init", nil, cfg, now).Profile
	matches := []DetectionMatch{{RuleID: RuleAgenticExploitLoop}, {RuleID: RuleCanaryAccess}, {RuleID: "custom", Severity: models.SeverityCritical}}
	for _, status := range []models.EBPFBaselineStatus{models.EBPFBaselineStatusActive, models.EBPFBaselineStatusFrozen} {
		b.Status = status
		before := CloneEBPFBaseline(b)
		exact := EvaluateBaselineProfile(b, &evt, "init", matches, cfg, now.Add(time.Hour))
		active := status == models.EBPFBaselineStatusActive
		if !exact.SuppressedPrimary || !slices.Equal(exact.SuppressedRuleIDs, []string{RuleAgenticExploitLoop}) || exact.Deviation != nil ||
			exact.ProfileModified != active || !reflect.DeepEqual(b, before) || !active && !reflect.DeepEqual(b, exact.Profile) ||
			active && (exact.Profile.Processes[0].Count != 2 || !exact.Profile.Processes[0].LastSeenAt.Equal(now.Add(time.Hour))) {
			t.Fatalf("approved exact match: %+v", exact)
		}
		if r := EvaluateBaselineProfile(b, &evt, "", matches, cfg, now); r.Deviation != nil || r.ProfileModified || r.SuppressedPrimary {
			t.Fatalf("unresolved parent: %+v", r)
		}
		for _, tc := range []struct {
			parent, exe   string
			uid           uint32
			deleted, high bool
		}{
			{"other", evt.Exe, evt.UID, false, false}, {"init", evt.Exe, 0, false, false}, {"init", "/bin/other", evt.UID, false, false},
			{"init", evt.Exe, evt.UID, true, true}, {"init", "/tmp/server", evt.UID, false, true},
		} {
			other := evt
			other.Exe, other.UID, other.ExeDeleted = tc.exe, tc.uid, tc.deleted
			r := EvaluateBaselineProfile(b, &other, tc.parent, matches, cfg, now)
			if r.SuppressedPrimary || r.ProfileModified || r.Deviation == nil || r.Deviation.RuleID != RuleBaselineDeviation ||
				r.Deviation.MITRETechnique != "T1059" || r.DeviationKind != "process" || r.DeviationEscalated != tc.high ||
				(r.Deviation.Severity == models.SeverityHigh) != tc.high || !reflect.DeepEqual(b, r.Profile) {
				t.Fatalf("drift %+v: %+v", tc, r)
			}
			if tc.high && EvaluateBaselineProfile(nil, &other, tc.parent, nil, cfg, now).ProfileModified {
				t.Fatalf("learned untrusted tuple: %+v", tc)
			}
		}
		bind := evt
		bind.Kind = models.RuntimeKindNetBind
		if r := EvaluateBaselineProfile(b, &bind, "init", []DetectionMatch{{RuleID: RuleUnexpectedBind}}, cfg, now); !r.SuppressedPrimary || r.Deviation != nil {
			t.Fatalf("bind process lookup: %+v", r)
		}
	}
}

func TestEBPFBaselineEgressAndInvariants(t *testing.T) {
	for _, rule := range []string{RuleCanaryAccess, RuleMemfdExec, RuleKernelModuleLoad, RuleContainerEscape, RulePreloadPersistence, RulePreloadWrite, RulePtraceInjection, RuleRawSocket, RuleReverseShell, RuleProcessMasquerade, RuleOffensiveTooling, RuleAgenticAttackChain, RuleCryptoMiner, RuleCredentialAccess, RuleUnexpectedPrivEsc} {
		if !IsNonSuppressibleRule(" "+strings.ToUpper(rule)+" ", models.SeverityInfo) {
			t.Errorf("suppressible invariant %s", rule)
		}
	}
	if IsNonSuppressibleRule("", models.SeverityLow) || !IsNonSuppressibleRule("", models.SeverityCritical) || !IsEventNonSuppressible(nil, DetectionMatch{}) {
		t.Fatal("empty rule or critical handling")
	}
	now := time.Unix(1770000000, 0).UTC()
	cfg := BaselineConfig{}
	evt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "client", Exe: "/bin/client", DestIP: "1.1.1.1", DestPort: 443, ContainerName: "app"}
	matches := []DetectionMatch{{RuleID: RuleSuspiciousOutbound}, {RuleID: RuleSuspiciousDNS}}
	b := EvaluateBaselineProfile(nil, &evt, "", nil, cfg, now).Profile
	b.Status = models.EBPFBaselineStatusActive
	evt.DestIP = "8.8.8.8"
	r := EvaluateBaselineProfile(b, &evt, "", matches, cfg, now.Add(time.Second))
	if !r.SuppressedPrimary || !r.ProfileModified || r.Profile.Egress[0].Count != 2 || len(r.SuppressedRuleIDs) != 2 || r.Deviation != nil {
		t.Fatalf("egress exact: %+v", r)
	}
	for _, exe := range []string{"/bin/iodine", "/tmp/client", "/bin/client"} {
		other := evt
		other.Exe, other.ExeDeleted = exe, exe == evt.Exe
		r := EvaluateBaselineProfile(b, &other, "", matches, cfg, now)
		if slices.Contains(r.SuppressedRuleIDs, RuleSuspiciousDNS) || exe != "/bin/iodine" && r.SuppressedPrimary {
			t.Errorf("unsafe suppression %s: %+v", exe, r)
		}
		if exe != "/bin/iodine" {
			if r.Deviation == nil || r.DeviationKind != "egress" || !r.DeviationEscalated || r.Deviation.Severity != models.SeverityHigh || r.ProfileModified {
				t.Errorf("unsafe egress %s did not emit escalated HIGH deviation without mutating profile: %+v", exe, r)
			}
		}
	}
	for _, port := range []uint16{9001, 9030} {
		evt.DestPort = port
		if !IsEventNonSuppressible(&evt, matches[0]) {
			t.Errorf("port %d was suppressible", port)
		}
	}
	b.Status = models.EBPFBaselineStatusFrozen
	r = EvaluateBaselineProfile(b, &evt, "", matches, cfg, now)
	if r.Deviation == nil || r.Deviation.MITRETechnique != "T1071" || r.Deviation.Severity != models.SeverityMedium || r.DeviationKind != "egress" ||
		r.DeviationEvidence["dst_port"] != evt.DestPort || r.ProfileModified || !reflect.DeepEqual(r.Profile, b) {
		t.Fatalf("public port drift: %+v", r)
	}
	evt.DestIP = "10.0.0.1"
	if r := EvaluateBaselineProfile(b, &evt, "", matches, cfg, now); r.Deviation != nil || r.SuppressedPrimary {
		t.Fatalf("private connection: %+v", r)
	}
	evt.Kind, evt.FilePath, evt.OpenFlags = models.RuntimeKindFileOpen, "/etc/crontab", 1
	if !IsEventNonSuppressible(&evt, DetectionMatch{}) {
		t.Fatal("persistence write was suppressible")
	}
}

func TestEBPFBaselineCacheIsolationAndBounds(t *testing.T) {
	e := NewBaselineEngine(BaselineConfig{})
	evt := models.RuntimeEvent{WorkspaceID: "ws", HostID: "host", Kind: models.RuntimeKindExec, Comm: "parent", PID: 1, PPID: 1}
	for i := 1; i <= maxBaselinePIDs+1; i++ {
		evt.PID = uint32(i)
		e.TrackExecPID(&evt)
	}
	if e.ResolveParentComm(&evt) != "" {
		t.Fatal("oldest PID not evicted")
	}
	evt.PPID = evt.PID
	if e.ResolveParentComm(&evt) != "parent" {
		t.Fatal("newest PID missing")
	}
	evt.WorkspaceID = "other"
	if e.ResolveParentComm(&evt) != "" {
		t.Fatal("PID leaked across workspaces")
	}
	var wg sync.WaitGroup
	for i := range maxBaselineHosts + 1 {
		wg.Go(func() {
			other := evt
			other.HostID = fmt.Sprint(i)
			e.TrackExecPID(&other)
			e.ResolveParentComm(&other)
		})
	}
	wg.Wait()
	if len(e.hosts) != maxBaselineHosts {
		t.Fatalf("hosts %d", len(e.hosts))
	}
	e.ResetWorkspace("other")
	if len(e.hosts) != 0 || e.order.Len() != 0 {
		t.Fatal("workspace reset retained PID state")
	}
}

func TestEBPFBaselineSanitizationAndExactIdentity(t *testing.T) {
	cfg := BaselineConfig{MaxProcessEntries: 999, MaxEgressEntries: 999, MaxProfilesPerHost: 999}.Normalized()
	if cfg.MaxProcessEntries != 256 || cfg.MaxEgressEntries != 256 || cfg.MaxProfilesPerHost != 64 || cfg.MinObservations != 50 || cfg.MinLearningWindow != 24*time.Hour {
		t.Fatalf("normalization: %+v", cfg)
	}
	b := models.EBPFBaseline{
		WorkloadKey: "TOKEN=private", PoisonedReason: "TOKEN=private", PromotedBy: "TOKEN=private",
		Processes: make([]models.EBPFBaselineProcessEntry, cfg.MaxProcessEntries+1),
		Egress:    make([]models.EBPFBaselineEgressEntry, cfg.MaxEgressEntries+1),
	}
	b.Processes[0].ParentComm = "TOKEN=private"
	b.Egress[0].Comm = "TOKEN=private"
	SanitizeEBPFBaseline(&b, cfg)
	if !b.ProcessesTruncated || !b.EgressTruncated || len(b.Processes) != cfg.MaxProcessEntries || len(b.Egress) != cfg.MaxEgressEntries ||
		cap(b.Processes) != cfg.MaxProcessEntries || cap(b.Egress) != cfg.MaxEgressEntries ||
		strings.Contains(fmt.Sprint(b), "private") {
		t.Fatal("baseline exceeded bounds, retained oversized capacity, or retained a secret")
	}
	small := models.EBPFBaseline{
		Processes: make([]models.EBPFBaselineProcessEntry, 1, 4096),
		Egress:    make([]models.EBPFBaselineEgressEntry, 0, 4096),
		BatchDelta: &models.EBPFBaselineDelta{
			ProcessDeltas: make([]models.EBPFBaselineProcessEntry, 1, 4096),
			EgressDeltas:  make([]models.EBPFBaselineEgressEntry, 0, 4096),
		},
	}
	SanitizeEBPFBaseline(&small, cfg)
	if cap(small.Processes) > cfg.MaxProcessEntries || cap(small.Egress) > cfg.MaxEgressEntries ||
		cap(small.BatchDelta.ProcessDeltas) > cfg.MaxProcessEntries || cap(small.BatchDelta.EgressDeltas) > cfg.MaxEgressEntries {
		t.Fatalf("oversized backing arrays retained on small slices: %d %d %d %d",
			cap(small.Processes), cap(small.Egress), cap(small.BatchDelta.ProcessDeltas), cap(small.BatchDelta.EgressDeltas))
	}
	evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "app", Exe: "/opt/TOKEN=one", ContainerName: "api"}
	now := time.Unix(1770000000, 0).UTC()
	profile := EvaluateBaselineProfile(nil, &evt, "init", nil, cfg, now).Profile
	profile.Status = models.EBPFBaselineStatusActive
	evt.Exe = "/opt/TOKEN=two"
	r := EvaluateBaselineProfile(profile, &evt, "init", []DetectionMatch{{RuleID: RuleAgenticReconBurst}}, cfg, now)
	if r.SuppressedPrimary || len(r.SuppressedRuleIDs) != 0 {
		t.Fatal("redaction collision suppressed an alert")
	}
}
