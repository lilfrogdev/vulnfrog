package main

import (
	"fmt"
	"regexp"
	"strings"
)

func (s *scanState) kubernetes(src string) error {
	docs, err := parseYAML(src)
	if err != nil {
		return err
	}
	for _, doc := range docs {
		s.manifest(doc)
	}
	return nil
}

func (s *scanState) manifest(doc *node) {
	if doc.get("apiVersion").str() == "" {
		return
	}
	r := resource{s, doc.get("kind").str(), doc.get("metadata", "name").str(), doc}
	spec := doc.get("spec")
	switch r.kind {
	case "List":
		for _, item := range doc.fields("items") {
			s.manifest(item)
		}
	case "Pod":
		r.pod(spec)
	case "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job":
		r.pod(spec.get("template", "spec"))
	case "CronJob":
		r.pod(spec.get("jobTemplate", "spec", "template", "spec"))
	case "Role", "ClusterRole":
		for _, rule := range doc.fields("rules") {
			for _, field := range []string{"verbs", "resources"} {
				if rule.get(field).match("*") != nil {
					r.flag(k8s4, rule.get(field), "rules."+field)
				}
			}
		}
	case "RoleBinding", "ClusterRoleBinding":
		if role := doc.get("roleRef", "name"); role.is("cluster-admin") {
			r.flag(k8s4, role, "roleRef.name")
		}
	case "Ingress":
		tls := spec.get("tls")
		if tls == nil || len(tls.children) == 0 {
			r.flag(k8s5, firstPresent(tls, spec), "spec.tls")
		}
	case "Secret":
		for _, field := range []string{"data", "stringData"} {
			if data := doc.get(field); data != nil {
				for _, entry := range data.children {
					if entry.str() != "" {
						r.flag(k8s5, entry, field)
					}
				}
			}
		}
	case "Service":
		return
	}
}

func (r resource) pod(spec *node) {
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if spec.get(field).is("true") {
			r.flag(k8s2, spec.get(field), field)
		}
	}
	for _, volume := range spec.fields("volumes") {
		if host := volume.get("hostPath"); host != nil && host.kind != 'n' && !host.is("null") {
			r.flag(k8s2, host, "volumes.hostPath")
		}
	}
	r.user(spec.get("securityContext"), "securityContext.")
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for i, container := range spec.fields(field) {
			prefix := fmt.Sprintf("%s[%d].", field, i)
			sc := container.get("securityContext")
			if sc.get("privileged").is("true") {
				r.flag(k8s1, sc.get("privileged"), prefix+"securityContext.privileged")
			}
			r.user(sc, prefix+"securityContext.")
			for j, e := range container.fields("env") {
				value := e.get("value")
				if value.str() != "" && (credentialName(e.get("name").str()) || secretValuePattern.MatchString(value.str())) {
					r.flag(k8s5, value, fmt.Sprintf("%senv[%d].value", prefix, j))
				}
			}
		}
	}
}

func (r resource) user(sc *node, prefix string) {
	if sc.get("runAsUser").is("0") {
		r.flag(k8s3, sc.get("runAsUser"), prefix+"runAsUser")
	}
	if sc.get("runAsNonRoot").is("false") {
		r.flag(k8s3, sc.get("runAsNonRoot"), prefix+"runAsNonRoot")
	}
}

var (
	stripSeparators    = strings.NewReplacer("_", "", "-", "", ".", "")
	secretValuePattern = regexp.MustCompile(`AKIA[0-9A-Z]{16}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}`)
)

func credentialName(name string) bool {
	normalized := stripSeparators.Replace(strings.ToLower(name))
	for _, word := range []string{"password", "passwd", "pwd", "secret", "token", "apikey", "privatekey", "accesskey", "credential", "authkey", "connectionstring", "databaseurl"} {
		if strings.Contains(normalized, word) {
			return true
		}
	}
	return normalized == "pass" || strings.HasSuffix(strings.ToLower(name), "_pass")
}
