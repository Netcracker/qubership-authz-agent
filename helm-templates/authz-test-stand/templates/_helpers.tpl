{{/*
The labels every object of a part carries. Most parts keep the single
selector label app: <name>, so the Makefile's deploy/<name> and a reader's
kubectl -l app=<name> address a part by its Service name. Exception: the
opt-in policyAdminMetrics Service selects the external authz-policy-admin
Pods by name: <targetName>, not by app: <name>.
Takes a dict: root (the chart context), name, component.
*/}}
{{- define "authz-test-stand.labels" -}}
app: {{ .name | quote }}
app.kubernetes.io/name: {{ .name | quote }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component | quote }}
app.kubernetes.io/part-of: authz-test-stand
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
The Pod security context of every part: a non-root user and the runtime's
default seccomp profile, as the restricted Pod Security Standard requires.
No runAsUser: each image names its own non-root user, and on OpenShift the
restricted SCC assigns a uid from the namespace range and rejects a pinned one.
The PostgreSQL image names root, so its container in database.yaml pins its
postgres user, and that part does not run on OpenShift.
*/}}
{{- define "authz-test-stand.podSecurityContext" -}}
runAsNonRoot: true
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{/*
The container security context of every part. Takes the value of
readOnlyRootFilesystem: true for every container except Keycloak, which
writes its database and its build under /opt/keycloak.
*/}}
{{- define "authz-test-stand.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: {{ . }}
capabilities:
  drop:
    - ALL
{{- end }}
