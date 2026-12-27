package main

import (
	"context"
	"crypto/ecdsa"
	"flag"
	"fmt"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

const cpMaxKeyPEMBytes = 64 << 10

func (a *cliApp) cmdComplianceFrameworks(args []string, g globalFlags) int {
	p := a.newParser("compliance frameworks", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog compliance frameworks [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	frameworks, err := c.ComplianceFrameworks(context.Background())
	if err != nil {
		return a.errf("compliance frameworks: %v", err)
	}
	if g.JSON {
		return a.emitJSON(map[string]any{"frameworks": frameworks}, "encode compliance frameworks")
	}
	rows := make([][]string, 0, len(frameworks))
	for _, fw := range frameworks {
		rows = append(rows, []string{
			fw.ID,
			fw.Name,
			fw.Version,
			strconv.Itoa(fw.ControlCount),
			strconv.Itoa(fw.AutomatedCount),
			strconv.Itoa(fw.PartialCount),
			strconv.Itoa(fw.ManualCount),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "VERSION", "CONTROLS", "AUTOMATED", "PARTIAL", "MANUAL"}, rows)
	return 0
}

func (a *cliApp) cmdComplianceEvaluate(args []string, g globalFlags) int {
	p := a.newParser("compliance evaluate", &g)
	frameworkID := p.fs.String("framework", "", "compliance framework ID")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog compliance evaluate --framework <id> [--tag k=v] [--json]")
	}
	framework := strings.TrimSpace(*frameworkID)
	if framework == "" {
		return a.usagef("--framework is required")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	eval, err := c.ComplianceEvaluateFramework(context.Background(), framework, tagFilters...)
	if err != nil {
		return a.errf("compliance evaluate: %v", err)
	}
	if g.JSON {
		return a.emitJSON(eval, "encode compliance evaluation")
	}
	fmt.Fprintf(a.stdout, "Framework:  %s (%s)\n", eval.Framework.ID, eval.Framework.Name)
	fmt.Fprintf(a.stdout, "Version:    %s\n", eval.Framework.Version)
	fmt.Fprintf(a.stdout, "Hosts:      eligible=%d total=%d observed=%d excluded=%d\n",
		eval.EligibleHosts, eval.TotalHosts, eval.ObservedHosts, eval.ExcludedHosts)
	fmt.Fprintf(a.stdout, "Controls:   passed=%d failed=%d unknown=%d manual=%d\n",
		eval.PassedControls, eval.FailedControls, eval.UnknownControls, eval.ManualReviewControls)
	fmt.Fprintf(a.stdout, "Automated pass rate: %s\n", cpFormatPassRate(eval.AutomatedPassRate))
	fmt.Fprintln(a.stdout)
	rows := make([][]string, 0, len(eval.Controls))
	for _, control := range eval.Controls {
		auto := control.AutomatedSubstatus
		if auto == "" {
			auto = "-"
		}
		rows = append(rows, []string{
			control.ControlID,
			control.EvidenceMode,
			colorStatus(control.Status, a.useColor()),
			auto,
			control.Title,
		})
	}
	writeTable(a.stdout, []string{"CONTROL", "MODE", "STATUS", "AUTO", "TITLE"}, rows)
	return 0
}

func cpFormatPassRate(rate *float64) string {
	if rate == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", *rate)
}

func cpParseFrameworkList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		id := strings.TrimSpace(part)
		if id == "" {
			return nil, fmt.Errorf("--frameworks contains an empty framework id")
		}
		if !compliance.ValidFrameworkID(id) {
			return nil, fmt.Errorf("unknown compliance framework %q", id)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("duplicate compliance framework %q", id)
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func (a *cliApp) cmdComplianceEvidencePack(args []string, g globalFlags) int {
	p := a.newParser("compliance evidence-pack", &g)
	outPath := p.fs.String("out", "", "write evidence pack archive to file")
	frameworksFlag := p.fs.String("frameworks", "", "comma-separated framework IDs (default: all)")
	signKeyPath := p.fs.String("sign-key", "", "sign locally with this P-256 private key PEM")
	sourcePubKeyPath := p.fs.String("source-pubkey", "", "verify a Hub-signed source pack with this public key PEM")
	includeVerified := p.fs.Bool("include-verified", false, "include verified closure rows")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog compliance evidence-pack --out <file.tar.gz> [--frameworks a,b] [--sign-key <pem>] [--source-pubkey <pem>] [--include-verified] [--tag k=v] [--json]")
	}
	out := strings.TrimSpace(*outPath)
	if out == "" {
		return a.usagef("--out is required")
	}
	frameworks, err := cpParseFrameworkList(*frameworksFlag)
	if err != nil {
		return a.usagef("%v", err)
	}
	signKeySet := false
	sourcePubKeySet := false
	p.fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "sign-key":
			signKeySet = true
		case "source-pubkey":
			sourcePubKeySet = true
		}
	})
	signPath := strings.TrimSpace(*signKeyPath)
	sourcePath := strings.TrimSpace(*sourcePubKeyPath)
	if signKeySet && signPath == "" {
		return a.usagef("--sign-key must not be empty")
	}
	if sourcePubKeySet && sourcePath == "" {
		return a.usagef("--source-pubkey must not be empty")
	}
	if sourcePath != "" && signPath == "" {
		return a.usagef("--source-pubkey requires --sign-key")
	}
	var privKey *ecdsa.PrivateKey
	var sourceVerifyOpts compliance.EvidencePackVerifyOptions
	if signPath != "" {
		privPEM, err := keymaterial.ReadRegularFileBounded(signPath, cpMaxKeyPEMBytes)
		if err != nil {
			return a.errf("read signing key %s: %v", signPath, err)
		}
		privKey, err = keymaterial.ParsePrivateKeyPEM(privPEM, "evidence-pack", cpMaxKeyPEMBytes)
		if err != nil {
			return a.errf("parse signing key %s: %v", signPath, err)
		}
		if sourcePath != "" {
			pubPEM, err := keymaterial.ReadRegularFileBounded(sourcePath, cpMaxKeyPEMBytes)
			if err != nil {
				return a.errf("read source public key %s: %v", sourcePath, err)
			}
			sourceVerifyOpts = compliance.EvidencePackVerifyOptions{
				PubKeyPEM:      pubPEM,
				PubKeySupplied: true,
				AllowUnsigned:  false,
			}
		} else {
			sourceVerifyOpts = compliance.EvidencePackVerifyOptions{AllowUnsigned: true}
		}
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	data, hubSigned, hubKeyID, err := c.ComplianceEvidencePack(context.Background(), frameworks, *includeVerified, tagFilters...)
	if err != nil {
		return a.errf("compliance evidence-pack: %v", err)
	}
	signed := false
	signingKeyID := ""
	locallySigned := false
	if privKey != nil {
		var manifest compliance.EvidencePackManifest
		data, manifest, err = compliance.ResignEvidencePackArchive(data, privKey, sourceVerifyOpts)
		if err != nil {
			return a.errf("sign evidence pack: %v", err)
		}
		signed = true
		signingKeyID = manifest.SigningKeyID
		locallySigned = true
	} else {
		signed = hubSigned
		signingKeyID = hubKeyID
	}
	if err := writeFileAtomic(out, data, 0o600); err != nil {
		return a.errf("write %s: %v", out, err)
	}
	if g.JSON {
		out := map[string]any{
			"ok":                 true,
			"out":                out,
			"bytes":              len(data),
			"signed":             signed,
			"source":             "hub",
			"locally_signed":     locallySigned,
			"signature_verified": false,
		}
		if locallySigned {
			out["source"] = "local"
		}
		if signingKeyID != "" {
			out["signing_key_id"] = signingKeyID
		}
		return a.emitJSON(out, "encode evidence-pack confirmation")
	}
	state := "unsigned"
	if locallySigned {
		state = "signed locally"
	} else if signed {
		state = "signed by hub"
	}
	fmt.Fprintf(a.stdout, "Wrote evidence pack to %s (%s, %s)\n", out, formatBytes(int64(len(data))), state)
	if signingKeyID != "" {
		fmt.Fprintf(a.stdout, "Signing key ID: %s\n", signingKeyID)
	}
	return 0
}

func (a *cliApp) cmdComplianceVerifyPack(args []string, g globalFlags) int {
	p := a.newParser("compliance verify-pack", &g)
	pubkeyPath := p.fs.String("pubkey", "", "expect a signature from this P-256 public key PEM")
	allowUnsigned := p.fs.Bool("allow-unsigned", false, "verify integrity only for an unsigned pack")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog compliance verify-pack <file.tar.gz> [--pubkey <pem>] [--allow-unsigned] [--json]")
	}
	packPath := pos[0]
	pubkeySupplied := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "pubkey" {
			pubkeySupplied = true
		}
	})
	opts := compliance.EvidencePackVerifyOptions{AllowUnsigned: *allowUnsigned}
	if pubkeySupplied {
		pubPath := strings.TrimSpace(*pubkeyPath)
		pubPEM, err := keymaterial.ReadRegularFileBounded(pubPath, cpMaxKeyPEMBytes)
		if err != nil {
			return a.errf("read public key %s: %v", pubPath, err)
		}
		opts.PubKeyPEM = pubPEM
		opts.PubKeySupplied = true
	}
	res, err := compliance.VerifyEvidencePackWithOptions(packPath, opts)
	if err != nil {
		if g.JSON {
			if werr := writeJSONOut(a.stdout, map[string]any{
				"valid":  false,
				"errors": []string{err.Error()},
			}); werr != nil {
				return a.errf("encode verify result: %v", werr)
			}
			return 1
		}
		return a.errf("verify pack: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode verify result: %v", err)
		}
		if res.Valid {
			return 0
		}
		return 1
	}
	mode := res.VerificationMode
	if mode == compliance.VerifyModeIntegrityOnly {
		mode = "integrity_only (unsigned)"
	}
	if mode == "" {
		mode = "-"
	}
	fmt.Fprintf(a.stdout, "Evidence pack: %s\n", packPath)
	fmt.Fprintf(a.stdout, "Valid: %t\n", res.Valid)
	fmt.Fprintf(a.stdout, "Signed: %t\n", res.Signed)
	fmt.Fprintf(a.stdout, "Verification mode: %s\n", mode)
	if res.SigningKeyID != "" {
		fmt.Fprintf(a.stdout, "Signing key ID: %s\n", res.SigningKeyID)
	}
	if res.ManifestSHA256 != "" {
		fmt.Fprintf(a.stdout, "Manifest SHA256: %s\n", res.ManifestSHA256)
	}
	fmt.Fprintf(a.stdout, "Files: %d\n", res.FileCount)
	if len(res.Errors) > 0 {
		fmt.Fprintln(a.stdout, "Errors:")
		for _, msg := range res.Errors {
			fmt.Fprintf(a.stdout, "  %s\n", msg)
		}
	}
	if res.Valid {
		return 0
	}
	return a.errf("evidence pack verification failed")
}
