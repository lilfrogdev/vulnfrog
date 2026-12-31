package main

import (
	"strconv"
	"strings"
	"time"
)

func (s *scanState) hcl(src string) error {
	doc, err := parseHCL(src)
	if err != nil {
		return err
	}
	for _, block := range doc.fields("resource", "data") {
		if len(block.labels) != 2 {
			return errSyntax
		}
		if block.key == "data" && block.labels[0] != "aws_iam_policy_document" {
			continue
		}
		if err := s.terraform(block.labels[0], block.labels[1], block); err != nil {
			return err
		}
	}
	return nil
}

func (s *scanState) terraformJSON(src string) error {
	doc, err := parseJSON(src, 1)
	if err != nil {
		return err
	}
	for _, section := range doc.fields("resource", "data") {
		for _, typ := range section.children {
			if section.key == "data" && typ.key != "aws_iam_policy_document" {
				continue
			}
			for _, named := range typ.children {
				for _, body := range named.list() {
					if err := s.terraform(typ.key, named.key, body); err != nil {
						return err
					}
				}
			}
		}
	}
	planned := map[string]bool{}
	var visit func(*node) error
	visit = func(module *node) error {
		for _, entry := range module.fields("resources") {
			if address := entry.get("address").str(); address != "" {
				planned[address] = true
			}
			if err := s.planResource(entry, entry.get("values")); err != nil {
				return err
			}
		}
		for _, child := range module.fields("child_modules") {
			if err := visit(child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(doc.get("planned_values", "root_module")); err != nil {
		return err
	}
	for _, change := range doc.fields("resource_changes") {
		if !planned[change.get("address").str()] {
			if err := s.planResource(change, change.get("change", "after")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *scanState) planResource(entry, body *node) error {
	if body == nil || body.kind == 'n' {
		return nil
	}
	kind, name := entry.get("type").str(), entry.get("name").str()
	address := strings.Split(entry.get("address").str(), ".")
	if len(address) >= 2 {
		if kind == "" {
			kind = address[len(address)-2]
		}
		if name == "" {
			name = address[len(address)-1]
		}
	}
	if entry.get("mode").is("data") && kind != "aws_iam_policy_document" {
		return nil
	}
	body.line = entry.line
	return s.terraform(kind, name, body)
}

func (s *scanState) terraform(kind, name string, body *node) error {
	r := resource{s, kind, name, body}
	switch {
	case s.enabled["tf-aws"] && strings.HasPrefix(kind, "aws_"):
		return r.aws()
	case s.enabled["tf-gcp"] && strings.HasPrefix(kind, "google_"):
		return r.gcp()
	case s.enabled["tf-azure"] && strings.HasPrefix(kind, "azurerm_"):
		r.azure()
	}
	return nil
}

func sensitiveRange(lo, hi string) bool {
	first, err := strconv.Atoi(lo)
	if err != nil {
		return false
	}
	last, err := strconv.Atoi(hi)
	if err != nil {
		return false
	}
	for _, port := range []int{22, 3389, 5432, 3306, 6379, 1433, 2375, 9200, 27017} {
		if first <= port && port <= last {
			return true
		}
	}
	return false
}

func sensitivePorts(ports []*node) *node {
	for _, port := range ports {
		if port.is("*", "-1", "all") {
			return port
		}
		lo, hi, ok := strings.Cut(port.text, "-")
		if !ok {
			hi = lo
		}
		if sensitiveRange(lo, hi) {
			return port
		}
	}
	return nil
}

func publicSource(rule *node, keys ...string) *node {
	for _, key := range keys {
		if rule.get(key).match("0.0.0.0/0", "::/0", "0:0:0:0:0:0:0:0/0") != nil {
			return rule.get(key)
		}
	}
	return nil
}

func isDynamicRef(n *node) bool {
	if n == nil {
		return false
	}
	if n.kind == '?' || n.kind == 't' {
		return true
	}
	return n.kind == 'w' && !n.is("true", "false", "null") && strings.Contains(n.text, ".")
}

func isOmittedOrFalse(n *node) bool {
	if n == nil || n.kind == 'n' || n.is("false", "null") {
		return true
	}
	return false
}

func (r resource) aws() error {
	b := r.body
	switch r.kind {
	case "aws_s3_bucket", "aws_s3_bucket_acl":
		if acl := b.get("acl"); acl.is("public-read", "public-read-write") {
			r.flag(aws1, acl, "acl")
		}
	case "aws_s3_bucket_public_access_block":
		flaggedExplicit := false
		missingField := ""
		for _, field := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			v := b.get(field)
			if v.is("false") {
				r.flag(aws1, v, field)
				flaggedExplicit = true
			} else if (v == nil || v.kind == 'n' || v.is("null")) && missingField == "" {
				missingField = field
			}
		}
		if !flaggedExplicit && missingField != "" {
			r.flag(aws1, b, missingField)
		}
	case "aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule":
		rules := b.fields("ingress")
		if r.kind != "aws_security_group" && !b.get("type").is("egress") {
			rules = []*node{b}
		}
		for _, rule := range rules {
			public := publicSource(rule, "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6")
			if public == nil {
				continue
			}
			proto := firstNonNull(rule.get("protocol"), rule.get("ip_protocol"))
			if proto.is("icmp", "icmpv6", "1", "58") {
				continue
			}
			from := rule.get("from_port")
			to := firstNonNull(rule.get("to_port"), from)
			if proto.is("-1", "all") || from.is("-1", "all") || sensitiveRange(from.str(), to.str()) {
				r.flag(aws2, public, "ingress."+public.key)
			}
		}
	case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_policy_document":
		policy := b
		if r.kind != "aws_iam_policy_document" {
			var err error
			policy, err = policyObject(b.get("policy"))
			if err != nil {
				return err
			}
		}
		for _, stmt := range policy.fields("Statement", "statement") {
			effect := firstNonNull(stmt.get("Effect"), stmt.get("effect"))
			effectOmitted := effect == nil || effect.kind == 'n'
			if !effect.is("Allow") && !(effectOmitted && r.kind == "aws_iam_policy_document") {
				continue
			}
			if stmt.get("Resource").match("*") == nil && stmt.get("resources").match("*") == nil && stmt.get("resource").match("*") == nil {
				continue
			}
			for _, field := range []string{"Action", "actions", "action"} {
				if stmt.get(field).match("*", "*:*") != nil {
					r.flag(aws3, stmt.get(field), "statement."+field)
					break
				}
			}
		}
	case "aws_ebs_volume":
		if enc := b.get("encrypted"); !isDynamicRef(enc) && isOmittedOrFalse(enc) {
			r.flag(aws4, firstPresent(enc, b), "encrypted")
		}
	case "aws_db_instance":
		if enc := b.get("storage_encrypted"); !isDynamicRef(enc) && isOmittedOrFalse(enc) {
			r.flag(aws4, firstPresent(enc, b), "storage_encrypted")
		}
	case "aws_kms_key":
		if rot := b.get("enable_key_rotation"); !isDynamicRef(rot) && isOmittedOrFalse(rot) {
			r.flag(aws4, firstPresent(rot, b), "enable_key_rotation")
		}
	case "aws_instance", "aws_launch_template":
		if r.kind == "aws_instance" {
			for _, dev := range b.fields("root_block_device") {
				if enc := dev.get("encrypted"); !isDynamicRef(enc) && isOmittedOrFalse(enc) {
					r.flag(aws4, firstPresent(enc, dev), "root_block_device.encrypted")
				}
			}
		}
		opts := b.fields("metadata_options")
		if len(opts) == 0 {
			r.flag(aws5, b, "metadata_options.http_tokens")
		}
		for _, opt := range opts {
			if tokens := opt.get("http_tokens"); !isDynamicRef(tokens) && !tokens.is("required") {
				r.flag(aws5, firstPresent(tokens, opt), "metadata_options.http_tokens")
			}
		}
	}
	return nil
}

func firstPresent(a, b *node) *node {
	if a != nil {
		return a
	}
	return b
}

func firstNonNull(a, b *node) *node {
	if a != nil && a.kind != 'n' {
		return a
	}
	return b
}

func policyObject(policy *node) (*node, error) {
	if policy == nil || !strings.HasPrefix(strings.TrimSpace(policy.text), "{") {
		return policy, nil
	}
	src := policy.text
	if policy.kind != 'h' {
		// Escaped newlines in a quoted JSON string occupy one physical source line.
		src = strings.ReplaceAll(src, "\n", " ")
	}
	return parseJSON(src, policy.valueLine)
}

func (r resource) gcp() error {
	b := r.body
	switch r.kind {
	case "google_storage_bucket":
		if b.get("uniform_bucket_level_access").is("false") {
			r.flag(gcp1, b.get("uniform_bucket_level_access"), "uniform_bucket_level_access")
		}
	case "google_compute_firewall":
		if b.get("direction").is("EGRESS") || b.get("disabled").is("true") {
			break
		}
		if source := publicSource(b, "source_ranges"); source != nil {
			for _, allow := range b.fields("allow") {
				proto, ports := allow.get("protocol"), allow.fields("ports")
				protoOmitted := proto == nil || proto.kind == 'n'
				if proto.is("all", "-1") || ((protoOmitted || proto.is("tcp", "udp", "6", "17", "sctp")) &&
					(len(ports) == 0 || sensitivePorts(ports) != nil)) {
					r.flag(gcp2, source, "source_ranges")
					break
				}
			}
		}
	case "google_kms_crypto_key":
		rot := b.get("rotation_period")
		if !isDynamicRef(rot) && !validRotationWithin90d(rot) {
			r.flag(gcp3, firstPresent(rot, b), "rotation_period")
		}
	case "google_container_cluster":
		if b.get("enable_legacy_abac").is("true") {
			r.flag(gcp4, b.get("enable_legacy_abac"), "enable_legacy_abac")
		}
		for _, config := range b.fields("master_authorized_networks_config") {
			for _, cidr := range config.fields("cidr_blocks") {
				block := firstPresent(cidr.get("cidr_block"), cidr)
				if block.is("0.0.0.0/0", "::/0", "0:0:0:0:0:0:0:0/0") {
					r.flag(gcp4, block, "master_authorized_networks_config.cidr_blocks")
				}
			}
		}
	default:
		rule := gcp1
		if strings.HasPrefix(r.kind, "google_project_iam_") {
			rule = gcp4
		} else if r.kind != "google_storage_bucket_iam_member" && r.kind != "google_storage_bucket_iam_binding" && r.kind != "google_storage_bucket_iam_policy" {
			return nil
		}
		policy, err := policyObject(b.get("policy_data"))
		if err != nil {
			return err
		}
		for _, binding := range append(policy.fields("bindings"), b) {
			for _, field := range []string{"member", "members"} {
				if binding.get(field).match("allUsers", "allAuthenticatedUsers") != nil {
					r.flag(rule, binding.get(field), field)
				}
			}
		}
	}
	return nil
}

func (r resource) azure() {
	b := r.body
	switch r.kind {
	case "azurerm_storage_account":
		for _, field := range []string{"allow_nested_items_to_be_public", "allow_blob_public_access"} {
			if b.get(field).is("true") {
				r.flag(azure1, b.get(field), field)
			}
		}
		for _, field := range []string{"enable_https_traffic_only", "https_traffic_only_enabled"} {
			if b.get(field).is("false") {
				r.flag(azure1, b.get(field), field)
			}
		}
		if tls := b.get("min_tls_version"); tls.is("TLS1_0", "TLS1_1", "TLS1.0", "TLS1.1", "TLS1") {
			r.flag(azure1, tls, "min_tls_version")
		}
	case "azurerm_network_security_group", "azurerm_network_security_rule":
		rules := b.fields("security_rule")
		if r.kind == "azurerm_network_security_rule" {
			rules = []*node{b}
		}
		for _, rule := range rules {
			if !rule.get("direction").is("Inbound") || !rule.get("access").is("Allow") ||
				sensitivePorts(rule.fields("destination_port_range", "destination_port_ranges")) == nil {
				continue
			}
			for _, key := range []string{"source_address_prefix", "source_address_prefixes"} {
				if rule.get(key).match("*", "Internet", "0.0.0.0/0", "::/0") != nil {
					r.flag(azure2, rule.get(key), key)
					break
				}
			}
		}
	case "azurerm_key_vault":
		if b.get("purge_protection_enabled").is("false") {
			r.flag(azure3, b.get("purge_protection_enabled"), "purge_protection_enabled")
		}
		if days := b.get("soft_delete_retention_days"); days != nil && !isDynamicRef(days) {
			if n, err := strconv.Atoi(days.str()); days.is("false", "0", "disabled") || (err == nil && n < 7) {
				r.flag(azure3, days, "soft_delete_retention_days")
			}
		}
	case "azurerm_kubernetes_cluster":
		if b.get("role_based_access_control_enabled").is("false") {
			r.flag(azure3, b.get("role_based_access_control_enabled"), "role_based_access_control_enabled")
		}
		for _, rbac := range b.fields("role_based_access_control") {
			if rbac.get("enabled").is("false") {
				r.flag(azure3, rbac.get("enabled"), "role_based_access_control.enabled")
			}
		}
	}
}

func validRotationWithin90d(rot *node) bool {
	if rot == nil || rot.kind == 'n' || rot.is("", "null") {
		return false
	}
	raw := strings.TrimSpace(rot.str())
	if d, err := time.ParseDuration(raw); err == nil {
		return d > 0 && d <= 90*24*time.Hour
	}
	if num, ok := strings.CutSuffix(strings.ToLower(raw), "d"); ok {
		if days, err := strconv.ParseFloat(num, 64); err == nil {
			return days > 0 && days <= 90
		}
	}
	return false
}
