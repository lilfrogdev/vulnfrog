package main

import "testing"

func TestSelfTestMutations(t *testing.T) {
	if failures := runSelfTest(); len(failures) > 0 {
		t.Fatalf("self-test failures: %v", failures)
	}
}

func TestCheckChartDir(t *testing.T) {
	if errs := checkChartDir(".."); len(errs) > 0 {
		t.Fatalf("checkChartDir(..): %v", errs)
	}
	if errs := checkChartDir(t.TempDir()); len(errs) == 0 {
		t.Fatal("checkChartDir accepted an empty directory")
	}
}

func TestVerifyManifestsBaseline(t *testing.T) {
	if errs := verifyManifests(syntheticValidManifests("default"), "default"); len(errs) > 0 {
		t.Fatalf("default baseline rejected: %v", errs)
	}
	if errs := verifyManifests(syntheticValidManifests("ebpf"), "ebpf"); len(errs) > 0 {
		t.Fatalf("ebpf baseline rejected: %v", errs)
	}
	if errs := verifyManifests(syntheticValidManifests("ebpf"), "default"); len(errs) == 0 {
		t.Fatal("ebpf manifests accepted in default mode")
	}
}

func TestVerifyManifestsSecurityMutations(t *testing.T) {
	cases := []struct {
		name string
		fn   func([]any)
	}{
		{
			"docker socket mount",
			func(docs []any) {
				spec := workloadSpec(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
				spec["volumes"] = append(asList(spec["volumes"]), map[string]any{
					"name":     "docker-sock",
					"hostPath": map[string]any{"path": "/var/run/docker.sock", "type": "Socket"},
				})
			},
		},
		{
			"agent token env",
			func(docs []any) {
				c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
				c["env"] = append(asList(c["env"]), map[string]any{"name": "VULNFROG_AGENT_TOKEN", "value": "x"})
			},
		},
		{
			"privileged container",
			func(docs []any) {
				c := firstContainer(findDoc(docs, "StatefulSet", "vulnfrog-server"))
				asMap(c["securityContext"])["privileged"] = true
			},
		},
		{
			"writable root filesystem",
			func(docs []any) {
				c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
				asMap(c["securityContext"])["readOnlyRootFilesystem"] = false
			},
		},
		{
			"unexpected hostPath mount",
			func(docs []any) {
				spec := workloadSpec(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
				spec["volumes"] = append(asList(spec["volumes"]), map[string]any{
					"name":     "extra",
					"hostPath": map[string]any{"path": "/etc/shadow", "type": "File"},
				})
				c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
				c["volumeMounts"] = append(asList(c["volumeMounts"]), map[string]any{
					"name": "extra", "mountPath": "/host/etc/shadow", "readOnly": true,
				})
			},
		},
		{
			"weakened network policy",
			func(docs []any) {
				asMap(findNP(docs, "agent")["spec"])["ingress"] = []any{map[string]any{}}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			docs := deepCopyDocs(syntheticValidManifests("default"))
			tc.fn(docs)
			errs := verifyManifests(docs, "default")
			if len(errs) == 0 {
				t.Fatalf("mutation %q was not rejected", tc.name)
			}
		})
	}
}

func TestLoadYamlAllSkipsEmptyDocuments(t *testing.T) {
	docs, err := loadYamlAll("---\na: 1\n---\n---\nb: 2\n")
	if err != nil {
		t.Fatalf("loadYamlAll: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("expected 2 docs, got %d", len(docs))
	}
	first := asMap(docs[0])
	second := asMap(docs[1])
	if first["a"] != 1 || second["b"] != 2 {
		t.Fatalf("unexpected docs: %v", docs)
	}
}
