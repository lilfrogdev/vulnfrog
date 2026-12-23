//go:build ignore

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
)

type profile struct {
	Name                  string `json:"name"`
	Seed                  int64  `json:"seed"`
	Hosts                 int    `json:"hosts"`
	ScanComponents        int    `json:"scan_components"`
	PackagesPerHost       int    `json:"packages_per_host"`
	CertsPerHost          int    `json:"certs_per_host"`
	SBOMComponentsPerHost int    `json:"sbom_components_per_host"`
}

type profilesFile struct {
	Profiles []profile `json:"profiles"`
}

type fixtureHost struct {
	ID       string             `json:"id"`
	Hostname string             `json:"hostname"`
	Address  string             `json:"address"`
	Packages []fixturePackage   `json:"packages"`
	Certs    []fixtureCert      `json:"certs"`
	SBOM     []fixtureComponent `json:"sbom_components"`
}

type fixturePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
}

type fixtureCert struct {
	Subject     string `json:"subject"`
	Issuer      string `json:"issuer"`
	NotAfter    string `json:"not_after"`
	SyntheticID string `json:"synthetic_id"`
}

type fixtureComponent struct {
	BOMRef  string `json:"bom_ref"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	License string `json:"license"`
}

func main() {
	profilesPath := flag.String("profiles", "bench/fixtures/profiles.json", "profiles JSON path")
	outDir := flag.String("out", "bench/fixtures/generated", "output directory")
	only := flag.String("profile", "", "generate only this profile name")
	flag.Parse()

	raw, err := os.ReadFile(*profilesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read profiles: %v\n", err)
		os.Exit(1)
	}
	var pf profilesFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		fmt.Fprintf(os.Stderr, "parse profiles: %v\n", err)
		os.Exit(1)
	}
	selected := false
	for _, p := range pf.Profiles {
		if *only != "" && p.Name != *only {
			continue
		}
		selected = true
		if err := generate(p, *outDir); err != nil {
			fmt.Fprintf(os.Stderr, "generate %s: %v\n", p.Name, err)
			os.Exit(1)
		}
		fmt.Printf("generated %s (%d hosts, %d scan components)\n", p.Name, p.Hosts, p.ScanComponents)
	}
	if !selected {
		fmt.Fprintf(os.Stderr, "no matching profile %q\n", *only)
		os.Exit(1)
	}
}

func generate(p profile, outDir string) error {
	rng := rand.New(rand.NewSource(p.Seed))
	dir := filepath.Join(outDir, p.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	hosts := make([]fixtureHost, 0, p.Hosts)
	for i := 0; i < p.Hosts; i++ {
		h := fixtureHost{
			ID:       fmt.Sprintf("host-synthetic-%04d", i),
			Hostname: fmt.Sprintf("synthetic-%04d.example.invalid", i),
			Address:  fmt.Sprintf("192.0.2.%d", (i%254)+1),
		}
		for j := 0; j < p.PackagesPerHost; j++ {
			h.Packages = append(h.Packages, fixturePackage{
				Name:    fmt.Sprintf("pkg-%03d", rng.Intn(900)+100),
				Version: fmt.Sprintf("%d.%d.%d", rng.Intn(4)+1, rng.Intn(20), rng.Intn(20)),
				Arch:    []string{"amd64", "arm64", "all"}[rng.Intn(3)],
			})
		}
		for j := 0; j < p.CertsPerHost; j++ {
			h.Certs = append(h.Certs, fixtureCert{
				Subject:     fmt.Sprintf("CN=synthetic-%04d-%d.invalid", i, j),
				Issuer:      "CN=Synthetic Test CA (no key material)",
				NotAfter:    fmt.Sprintf("2030-01-%02dT00:00:00Z", (j%27)+1),
				SyntheticID: fmt.Sprintf("synthetic-cert-%04d-%d", i, j),
			})
		}
		for j := 0; j < p.SBOMComponentsPerHost; j++ {
			h.SBOM = append(h.SBOM, fixtureComponent{
				BOMRef:  fmt.Sprintf("pkg:generic/synthetic-lib-%03d@1.%d.%d", rng.Intn(900)+100, rng.Intn(9), rng.Intn(9)),
				Type:    "library",
				Name:    fmt.Sprintf("synthetic-lib-%03d", rng.Intn(900)+100),
				Version: fmt.Sprintf("1.%d.%d", rng.Intn(9), rng.Intn(9)),
				License: []string{"Apache-2.0", "MIT", "BSD-3-Clause"}[rng.Intn(3)],
			})
		}
		hosts = append(hosts, h)
	}
	hostsRaw, err := json.MarshalIndent(map[string]any{
		"profile":   p.Name,
		"seed":      p.Seed,
		"hosts":     hosts,
		"synthetic": true,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.json"), append(hostsRaw, '\n'), 0o644); err != nil {
		return err
	}
	components := make([]fixtureComponent, 0, p.ScanComponents)
	for i := 0; i < p.ScanComponents; i++ {
		ecosystem := []string{"npm", "pypi", "golang", "cargo", "deb"}[rng.Intn(5)]
		name := fmt.Sprintf("synthetic-component-%05d", i)
		components = append(components, fixtureComponent{
			BOMRef:  fmt.Sprintf("pkg:%s/%s@%d.%d.%d", ecosystem, name, rng.Intn(5), rng.Intn(20), rng.Intn(20)),
			Type:    "library",
			Name:    name,
			Version: fmt.Sprintf("%d.%d.%d", rng.Intn(5), rng.Intn(20), rng.Intn(20)),
			License: []string{"Apache-2.0", "MIT", "BSD-3-Clause"}[rng.Intn(3)],
		})
	}
	scanRaw, err := json.MarshalIndent(map[string]any{
		"profile":    p.Name,
		"seed":       p.Seed,
		"components": components,
		"synthetic":  true,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "scan-components.json"), append(scanRaw, '\n'), 0o644)
}
