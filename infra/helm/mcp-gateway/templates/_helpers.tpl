{{- define "verigate.name" -}}
verigate-mcp-gateway
{{- end -}}

{{- define "verigate.labels" -}}
app.kubernetes.io/name: {{ include "verigate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
