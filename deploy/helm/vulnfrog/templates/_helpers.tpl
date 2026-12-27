{{- define "vulnfrog.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vulnfrog.fullname" -}}
{{- $raw := .Release.Name -}}
{{- if not (contains .Chart.Name .Release.Name) -}}
{{- $raw = printf "%s-%s" .Release.Name .Chart.Name -}}
{{- end -}}
{{- $name := regexReplaceAll "[^a-z0-9-]" (lower $raw) "-" | trimAll "-" -}}
{{- if not (regexMatch "^[a-z]" $name) -}}
{{- $name = printf "vf-%s" $name -}}
{{- end -}}
{{- $name | trunc 43 | trimAll "-" -}}
{{- end -}}

{{- define "vulnfrog.serverName" -}}
{{- printf "%s-server" (include "vulnfrog.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vulnfrog.headlessServiceName" -}}
{{- printf "%s-headless" (include "vulnfrog.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vulnfrog.agentName" -}}
{{- printf "%s-agent" (include "vulnfrog.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vulnfrog.commonLabels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/name: {{ include "vulnfrog.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "vulnfrog.serverSelectorLabels" -}}
app.kubernetes.io/name: {{ include "vulnfrog.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: {{ "server" | quote }}
{{- end -}}

{{- define "vulnfrog.agentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "vulnfrog.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: {{ "agent" | quote }}
{{- end -}}

{{- define "vulnfrog.readinessTestSelectorLabels" -}}
app.kubernetes.io/name: {{ include "vulnfrog.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: {{ "readiness-test" | quote }}
{{- end -}}

{{- define "vulnfrog.serverLabels" -}}
{{ include "vulnfrog.commonLabels" . }}
app.kubernetes.io/component: {{ "server" | quote }}
{{- end -}}

{{- define "vulnfrog.agentLabels" -}}
{{ include "vulnfrog.commonLabels" . }}
app.kubernetes.io/component: {{ "agent" | quote }}
{{- end -}}

{{- define "vulnfrog.readinessTestLabels" -}}
{{ include "vulnfrog.commonLabels" . }}
app.kubernetes.io/component: {{ "readiness-test" | quote }}
{{- end -}}

{{- define "vulnfrog.image" -}}
{{- $img := .image -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $img.repository (toString $img.tag) -}}
{{- end -}}
{{- end -}}

{{- define "vulnfrog.serverImage" -}}
{{- include "vulnfrog.image" (dict "image" .Values.server.image) -}}
{{- end -}}

{{- define "vulnfrog.agentImage" -}}
{{- include "vulnfrog.image" (dict "image" .Values.agent.image) -}}
{{- end -}}

{{- define "vulnfrog.serverScheme" -}}
{{- if eq .Values.server.tls.mode "manual" -}}https{{- else -}}http{{- end -}}
{{- end -}}

{{- define "vulnfrog.serverBaseURL" -}}
{{- if .Values.server.baseURL -}}
{{- $url := .Values.server.baseURL -}}
{{- if not (regexMatch "^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$" $url) -}}
{{- fail (printf "server.baseURL must be a canonical credential-free origin URL with no path, query, or fragment, got %q" $url) -}}
{{- end -}}
{{- if or (contains "@" $url) (contains "?" $url) (contains "#" $url) (contains ".." $url) (regexMatch "\\s" $url) -}}
{{- fail (printf "server.baseURL must not contain credentials, query, fragment, whitespace, or '..', got %q" $url) -}}
{{- end -}}
{{- $portPart := regexFind ":[0-9]{1,5}$" $url -}}
{{- if $portPart -}}
{{- $portNum := atoi (trimAll ":" $portPart) -}}
{{- if or (lt $portNum 1) (gt $portNum 65535) -}}
{{- fail (printf "server.baseURL port must be within 1..65535, got %v" $portNum) -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.server.tls.mode "manual") (hasPrefix "http://" $url) -}}
{{- fail (printf "server.baseURL must use https:// when server.tls.mode=manual, got %q" $url) -}}
{{- end -}}
{{- $url -}}
{{- else -}}
{{- printf "%s://%s.%s.svc.cluster.local:%v" (include "vulnfrog.serverScheme" .) (include "vulnfrog.fullname" .) .Release.Namespace .Values.server.service.port -}}
{{- end -}}
{{- end -}}

{{- define "vulnfrog.agentServerURL" -}}
{{- if .Values.agent.serverURL -}}
{{- $url := .Values.agent.serverURL -}}
{{- if not (regexMatch "^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^\\s?#]*)?$" $url) -}}
{{- fail (printf "agent.serverURL must be a canonical https:// URL, got %q" $url) -}}
{{- end -}}
{{- if or (contains "@" $url) (contains "?" $url) (contains "#" $url) (contains ".." $url) -}}
{{- fail (printf "agent.serverURL must not contain credentials, query, fragment, or '..', got %q" $url) -}}
{{- end -}}
{{- $portPart := regexFind ":[0-9]{1,5}(/|$)" $url -}}
{{- if $portPart -}}
{{- $portNum := atoi (trimAll ":/" $portPart) -}}
{{- if or (lt $portNum 1) (gt $portNum 65535) -}}
{{- fail (printf "agent.serverURL port must be within 1..65535, got %v" $portNum) -}}
{{- end -}}
{{- end -}}
{{- $url -}}
{{- else -}}
{{- if not .Values.server.enabled -}}
{{- fail "agent.serverURL is empty: agent requires server.enabled=true with server.tls.mode=manual" -}}
{{- end -}}
{{- if ne .Values.server.tls.mode "manual" -}}
{{- fail "agent.serverURL is empty: agent requires server.tls.mode=manual (never derive an http:// URL)" -}}
{{- end -}}
{{- printf "https://%s.%s.svc.cluster.local:%v" (include "vulnfrog.fullname" .) .Release.Namespace .Values.server.service.port -}}
{{- end -}}
{{- end -}}

{{- define "vulnfrog.agentNodeTokenPath" -}}
{{- $path := .Values.agent.credentials.nodeTokenPath -}}
{{- if not (regexMatch "^/(var/lib/vulnfrog|var/lib/vulnfrog-agent|etc/vulnfrog|run/vulnfrog)/[A-Za-z0-9._-]+$" $path) -}}
{{- fail (printf "agent.credentials.nodeTokenPath must live in an approved credential directory, got %q" $path) -}}
{{- end -}}
{{- if regexMatch "\\.\\.|/\\.$" $path -}}
{{- fail (printf "agent.credentials.nodeTokenPath must not contain traversal segments, got %q" $path) -}}
{{- end -}}
{{- $path -}}
{{- end -}}

{{- define "vulnfrog.tlsSecretName" -}}
{{- .Values.server.tls.existingSecret -}}
{{- end -}}

{{- define "vulnfrog.k8sCollectorServiceAccountName" -}}
{{- $collector := .Values.k8sCollector | default dict -}}
{{- $sa := $collector.serviceAccount | default dict -}}
{{- $create := true -}}
{{- if hasKey $sa "create" -}}
{{- $create = $sa.create -}}
{{- end -}}
{{- $name := $sa.name | default "" -}}
{{- if eq (lower $name) "default" -}}
{{- fail "k8sCollector.serviceAccount.name must not be \"default\"" -}}
{{- end -}}
{{- if eq (trim $name) "" -}}
{{- if not $create -}}
{{- fail "k8sCollector.serviceAccount.name is required when k8sCollector.serviceAccount.create is false" -}}
{{- end -}}
{{- $name = printf "%s-k8s-collector" (include "vulnfrog.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- else if or (gt (len $name) 253) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" $name)) -}}
{{- fail (printf "k8sCollector.serviceAccount.name must be a DNS-1123 subdomain, got %q" $name) -}}
{{- end -}}
{{- $name -}}
{{- end -}}
