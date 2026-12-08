{{/* Chart name. */}}
{{- define "oauthz.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Fully qualified app name. */}}
{{- define "oauthz.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "oauthz.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Labels shared by every component. */}}
{{- define "oauthz.commonLabels" -}}
helm.sh/chart: {{ include "oauthz.chart" . }}
app.kubernetes.io/name: {{ include "oauthz.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Labels of the server's objects. */}}
{{- define "oauthz.labels" -}}
{{ include "oauthz.commonLabels" . }}
app.kubernetes.io/component: server
{{- end }}

{{- define "oauthz.selectorLabels" -}}
app.kubernetes.io/name: {{ include "oauthz.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end }}

{{- define "oauthz.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "oauthz.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "oauthz.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end }}
{{- end }}

{{- define "oauthz.secretName" -}}
{{- include "oauthz.fullname" . }}
{{- end }}

{{- define "oauthz.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "oauthz.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "oauthz.postgresql.secretName" -}}
{{- default (include "oauthz.postgresql.fullname" .) .Values.postgresql.auth.existingSecret }}
{{- end }}

{{- define "oauthz.redis.fullname" -}}
{{- printf "%s-redis" (include "oauthz.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
A value kept across upgrades: the existing Secret's key if present, else the
given value, else a generated one. Args: (dict "ctx" . "name" secretName "key" key "value" explicit "generate" "alnum|bytes").
*/}}
{{- define "oauthz.persistedSecret" -}}
{{- $existing := lookup "v1" "Secret" .ctx.Release.Namespace .name -}}
{{- if .value -}}
{{- .value -}}
{{- else if and $existing $existing.data (hasKey $existing.data .key) -}}
{{- index $existing.data .key | b64dec -}}
{{- else if eq .generate "bytes" -}}
{{- randBytes 32 -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end }}

{{/* Whether the server terminates TLS itself (built-in HTTPS or mTLS). */}}
{{- define "oauthz.tlsEnabled" -}}
{{- if or .Values.tls.enabled .Values.mtls.enabled }}true{{ end -}}
{{- end }}

{{/* Whether the server certificate comes from files (not ACME). */}}
{{- define "oauthz.serverCertFiles" -}}
{{- if or (and .Values.mtls.enabled .Values.mtls.server.cert.secretName) .Values.tls.existingSecret }}true{{ end -}}
{{- end }}

{{/* Whether the server-side TLS volume has anything to mount. */}}
{{- define "oauthz.tlsServerVolume" -}}
{{- if and (include "oauthz.tlsEnabled" .) (or .Values.mtls.enabled (include "oauthz.serverCertFiles" .)) }}true{{ end -}}
{{- end }}

{{/* Whether the outbound (clients) TLS volume has anything to mount. */}}
{{- define "oauthz.tlsClientVolume" -}}
{{- if or .Values.clients.ca.secretName .Values.clients.cert.secretName }}true{{ end -}}
{{- end }}

{{/* The canonical public origin. */}}
{{- define "oauthz.publicUrl" -}}
{{- if .Values.config.publicUrl -}}
{{- .Values.config.publicUrl | trimSuffix "/" -}}
{{- else if and .Values.ingress.enabled .Values.ingress.hosts -}}
{{- $host := (index .Values.ingress.hosts 0).host -}}
{{- $tls := false -}}
{{- range .Values.ingress.tls }}{{ if has $host .hosts }}{{ $tls = true }}{{ end }}{{ end -}}
{{- if $tls }}https://{{ $host }}{{ else }}http://{{ $host }}{{ end -}}
{{- else if include "oauthz.tlsEnabled" . -}}
https://{{ include "oauthz.fullname" . }}.{{ .Release.Namespace }}.svc.cluster.local
{{- else -}}
http://{{ include "oauthz.fullname" . }}.{{ .Release.Namespace }}.svc.cluster.local
{{- end -}}
{{- end }}

{{/* Whether a PodDisruptionBudget makes sense. */}}
{{- define "oauthz.pdbEnabled" -}}
{{- if kindIs "bool" .Values.podDisruptionBudget.enabled -}}
{{- .Values.podDisruptionBudget.enabled -}}
{{- else if .Values.autoscaling.enabled -}}
{{- gt (int .Values.autoscaling.minReplicas) 1 -}}
{{- else -}}
{{- gt (int .Values.replicaCount) 1 -}}
{{- end -}}
{{- end }}

{{/* Validates combinations that cannot work. */}}
{{- define "oauthz.validate" -}}
{{- if and (not .Values.postgresql.enabled) (not .Values.externalDatabase.url) (not .Values.externalDatabase.existingSecret) -}}
{{- fail "postgresql.enabled is false: set externalDatabase.url or externalDatabase.existingSecret" -}}
{{- end -}}
{{- if not (has .Values.pqc.mode (list "strict" "loose")) -}}
{{- fail (printf "pqc.mode must be strict or loose, not %q" .Values.pqc.mode) -}}
{{- end -}}
{{- if and .Values.postgresql.enabled .Values.pqc.enabled (eq .Values.pqc.mode "strict") -}}
{{- fail "pqc.mode=strict needs TLS 1.3 with ML-KEM to the database, which the bundled PostgreSQL does not serve: use externalDatabase with sslmode=verify-full, or set pqc.mode=loose" -}}
{{- end -}}
{{- if and (include "oauthz.tlsEnabled" .) (not (hasPrefix "https://" (include "oauthz.publicUrl" .))) -}}
{{- fail "tls.enabled and mtls.enabled need an https config.publicUrl" -}}
{{- end -}}
{{- if .Values.mtls.enabled -}}
{{- $s := .Values.mtls.server -}}
{{- if not $s.ca.secretName -}}
{{- fail "mutual TLS is required: set mtls.server.ca.secretName (and mtls.server.cert/key, the server certificate), or set mtls.enabled=false" -}}
{{- end -}}
{{- if ne (not $s.cert.secretName) (not $s.key.secretName) -}}
{{- fail "set both mtls.server.cert.secretName and mtls.server.key.secretName, or neither" -}}
{{- end -}}
{{- if not (or $s.cert.secretName .Values.tls.existingSecret .Values.tls.enabled) -}}
{{- fail "mutual TLS is required: set mtls.server.cert.secretName and mtls.server.key.secretName (or tls.existingSecret, or tls.enabled for ACME), or set mtls.enabled=false" -}}
{{- end -}}
{{- if not .Values.tls.httpRedirect -}}
{{- fail "tls.httpRedirect=false would serve the application over plain HTTP; it needs mtls.enabled=false" -}}
{{- end -}}
{{- range $f := list "ca" "cert" "key" -}}
{{- if not (index $s $f).key -}}{{- fail (printf "mtls.server.%s.key: the file name in the Secret is empty" $f) -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if ne (not .Values.clients.cert.secretName) (not .Values.clients.key.secretName) -}}
{{- fail "set both clients.cert.secretName and clients.key.secretName, or neither" -}}
{{- end -}}
{{- range $f := list "ca" "cert" "key" -}}
{{- if and (index $.Values.clients $f).secretName (not (index $.Values.clients $f).key) -}}{{- fail (printf "clients.%s.key: the file name in the Secret is empty" $f) -}}{{- end -}}
{{- end -}}
{{- range $name, $path := .Values.routes -}}
{{- if not (regexMatch "^[a-z_]+$" $name) -}}
{{- fail (printf "routes: %q is not a route name" $name) -}}
{{- end -}}
{{- if not (hasPrefix "/" (toString $path)) -}}
{{- fail (printf "routes.%s: %q must start with /" $name $path) -}}
{{- end -}}
{{- end -}}
{{- end }}
