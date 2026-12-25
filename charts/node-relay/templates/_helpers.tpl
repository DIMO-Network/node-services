{{/*
Expand the name of the chart.
*/}}
{{- define "node-relay.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "node-relay.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "node-relay.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "node-relay.labels" -}}
helm.sh/chart: {{ include "node-relay.chart" . }}
{{ include "node-relay.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "node-relay.selectorLabels" -}}
app.kubernetes.io/name: {{ include "node-relay.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "node-relay.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "node-relay.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- required "serviceAccount.name: node-relay never runs as the default ServiceAccount" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
The Secret that External Secrets writes. A restart (a new node-relay/restore annotation) gives it a new name, so the new pods wait for a
fresh copy of the secret and can't start with the old key.
*/}}
{{- define "node-relay.secretName" -}}
{{- include "node-relay.fullname" . }}-secret
{{- with index .Values.podAnnotations "node-relay/restore" }}-{{ . | toString | sha256sum | trunc 8 }}{{ end }}
{{- end }}

{{/*
90% of the memory limit: Go doesn't know of it by itself, and near it has to collect harder instead of growing.
*/}}
{{- define "node-relay.goMemLimit" -}}
{{- $limit := .Values.resources.limits.memory -}}
{{- if not (regexMatch "^[0-9]+Mi$" $limit) }}{{ fail "resources.limits.memory has to be in Mi" }}{{ end -}}
{{- div (mul 9 (trimSuffix "Mi" $limit | int)) 10 }}MiB
{{- end }}

{{/*
How many nodes a pod's memory is for: 8 with 512 MiB, and one more for each 55 MiB.
*/}}
{{- define "node-relay.nodes" -}}
{{- $limit := trimSuffix "Mi" .Values.resources.limits.memory | int -}}
{{- if ge $limit 512 }}{{ add 8 (div (sub $limit 512) 55) }}{{ else }}{{ div (mul 8 $limit) 512 }}{{ end -}}
{{- end }}
