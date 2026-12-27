package main

import (
	"context"
	"flag"
	"fmt"
	"strings"

	samlpkg "github.com/lilfrogdev/vulnfrog/internal/auth/saml"
)

const (
	entSAMLMaxMetadataBytes = 512 << 10
	entSAMLMaxCertBytes     = 64 << 10
)

func (a *cliApp) cmdSAML(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return a.cmdSAMLList(args[1:], g)
		case "add":
			return a.cmdSAMLAdd(args[1:], g)
		case "delete":
			return a.cmdSAMLDelete(args[1:], g)
		case "metadata":
			return a.cmdSAMLMetadata(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, "usage: vulnfrog saml <list|add|delete|metadata> [flags]")
			return 0
		}
	}
	fmt.Fprintln(a.stderr, "usage: vulnfrog saml <list|add|delete|metadata> [flags]")
	return 2
}

func (a *cliApp) cmdSAMLList(args []string, g globalFlags) int {
	p := a.newParser("saml list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog saml list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	providers, err := c.ListSAMLProviders(context.Background())
	if err != nil {
		return a.errf("saml list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"providers": providers}, "SAML providers"); done {
		return code
	}
	rows := make([][]string, 0, len(providers))
	for _, provider := range providers {
		rows = append(rows, []string{
			provider.ID,
			provider.Name,
			opsYesNo(provider.Enabled),
			provider.SPEntityID,
			provider.IDPEntityID,
			provider.IDPSSOURL,
			provider.IDPSSOBinding,
			provider.DefaultRole,
			opsYesNo(provider.AutoProvision),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "ENABLED", "SP ENTITY ID", "IDP ENTITY ID", "SSO URL", "BINDING", "DEFAULT ROLE", "AUTO PROVISION"}, rows)
	return 0
}

func (a *cliApp) cmdSAMLAdd(args []string, g globalFlags) int {
	p := a.newParser("saml add", &g)
	name := p.fs.String("name", "", "SAML provider name")
	spEntityID := p.fs.String("sp-entity-id", "", "service provider entity ID")
	idpMetadataPath := p.fs.String("idp-metadata", "", "IdP metadata XML file")
	idpEntityID := p.fs.String("idp-entity-id", "", "IdP entity ID")
	idpSSOURL := p.fs.String("idp-sso-url", "", "IdP single sign-on URL")
	idpCertPath := p.fs.String("idp-cert", "", "IdP signing certificate PEM file")
	binding := p.fs.String("binding", "redirect", "SSO binding (redirect or post)")
	defaultRole := p.fs.String("default-role", "", "default role (viewer or member)")
	autoProvision := p.fs.Bool("auto-provision", false, "auto-provision users on first login")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog saml add --name <name> --sp-entity-id <id> [--idp-metadata <file> | --idp-entity-id <id> --idp-sso-url <url> --idp-cert <pem>] [--binding redirect|post] [--default-role viewer|member] [--auto-provision] [--json]")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	nameVal := strings.TrimSpace(*name)
	if nameVal == "" {
		return a.usagef("--name is required")
	}
	spVal := strings.TrimSpace(*spEntityID)
	if spVal == "" {
		return a.usagef("--sp-entity-id is required")
	}
	roleVal := strings.ToLower(strings.TrimSpace(*defaultRole))
	if roleVal != "" && roleVal != "viewer" && roleVal != "member" {
		return a.usagef("invalid --default-role %q (valid: viewer, member)", *defaultRole)
	}
	bindingVal := strings.ToLower(strings.TrimSpace(*binding))
	metaPath := strings.TrimSpace(*idpMetadataPath)
	var entityVal, ssoVal, certsPEM string
	if metaPath != "" {
		if visited["idp-entity-id"] || visited["idp-sso-url"] || visited["idp-cert"] {
			return a.usagef("use either --idp-metadata or explicit --idp-entity-id/--idp-sso-url/--idp-cert flags")
		}
		raw, err := readBoundedRegularFile(metaPath, entSAMLMaxMetadataBytes)
		if err != nil {
			return a.errf("read IdP metadata %s: %v", metaPath, err)
		}
		parsed, err := samlpkg.ParseIDPMetadata(raw)
		if err != nil {
			return a.errf("parse IdP metadata %s: %v", metaPath, err)
		}
		entityVal = strings.TrimSpace(parsed.EntityID)
		ssoVal = strings.TrimSpace(parsed.IDPSSOURL)
		certsPEM = parsed.IDPCertsPEM
		if !visited["binding"] {
			bindingVal = strings.TrimSpace(parsed.SSOBinding)
		}
	} else {
		entityVal = strings.TrimSpace(*idpEntityID)
		ssoVal = strings.TrimSpace(*idpSSOURL)
		if entityVal == "" {
			return a.usagef("--idp-entity-id is required (or use --idp-metadata)")
		}
		if ssoVal == "" {
			return a.usagef("--idp-sso-url is required (or use --idp-metadata)")
		}
		certPath := strings.TrimSpace(*idpCertPath)
		if certPath == "" {
			return a.usagef("--idp-cert is required (or use --idp-metadata)")
		}
		raw, err := readBoundedRegularFile(certPath, entSAMLMaxCertBytes)
		if err != nil {
			return a.errf("read IdP certificate %s: %v", certPath, err)
		}
		certsPEM = strings.TrimSpace(string(raw))
		if certsPEM == "" {
			return a.errf("IdP certificate file %s is empty", certPath)
		}
	}
	if bindingVal == "" {
		bindingVal = "redirect"
	}
	if bindingVal != "redirect" && bindingVal != "post" {
		return a.usagef("invalid --binding %q (valid: redirect, post)", *binding)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	provider, err := c.CreateSAMLProvider(context.Background(), SAMLProviderCreateRequest{
		Name:          nameVal,
		Enabled:       true,
		SPEntityID:    spVal,
		IDPEntityID:   entityVal,
		IDPSSOURL:     ssoVal,
		IDPSSOBinding: bindingVal,
		IDPCertsPEM:   certsPEM,
		DefaultRole:   roleVal,
		AutoProvision: *autoProvision,
	})
	if err != nil {
		return a.errf("saml add: %v", err)
	}
	if code, done := writeJSONField(a, g, provider, "SAML provider"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "SAML provider created")
	fmt.Fprintf(a.stdout, "  ID: %s\n  Name: %s\n  SP entity ID: %s\n  IdP entity ID: %s\n  Binding: %s\n",
		provider.ID, provider.Name, provider.SPEntityID, provider.IDPEntityID, provider.IDPSSOBinding)
	return 0
}

func (a *cliApp) cmdSAMLDelete(args []string, g globalFlags) int {
	p := a.newParser("saml delete", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog saml delete <provider-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.DeleteSAMLProvider(context.Background(), id); err != nil {
		return a.errf("saml delete: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Deleted SAML provider %s\n", id)
	return 0
}

func (a *cliApp) cmdSAMLMetadata(args []string, g globalFlags) int {
	p := a.newParser("saml metadata", &g)
	out := p.fs.String("out", "", "write SP metadata XML to a file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog saml metadata <provider-id> [--out <file>] [--json]")
	}
	providerID := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	data, err := c.SAMLMetadata(context.Background(), providerID)
	if err != nil {
		return a.errf("saml metadata: %v", err)
	}
	outPath := strings.TrimSpace(*out)
	if outPath == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := writeFileAtomic(outPath, data, 0o600); err != nil {
		return a.errf("write %s: %v", outPath, err)
	}
	if code, done := writeJSONField(a, g, map[string]any{
		"ok":    true,
		"out":   outPath,
		"bytes": len(data),
	}, "SAML metadata confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Wrote SAML metadata to %s (%s)\n", outPath, formatBytes(int64(len(data))))
	return 0
}
