{{/*
The name of the Secret that holds the connection properties of the database:
AUTHZ_POLICY_ADMIN_DATABASE_SECRET where it is set, and otherwise the Secret
that the DatabaseSecretClaim of database.yaml asks the DBaaS Operator to write.
*/}}
{{- define "authz-policy-admin.databaseSecret" -}}
{{- .Values.AUTHZ_POLICY_ADMIN_DATABASE_SECRET | default (printf "%s-postgresql-service-default-credentials" .Values.SERVICE_NAME) -}}
{{- end -}}

{{/*
Checks the values the HorizontalPodAutoscaler reads. horizontalpodautoscaler.yaml
includes it on its first line: the autoscaler renders on every install, and
Helm renders the templates of a directory in reverse lexical order and stops at
the first error, so a refused combination fails with its own message before any
template reads those values.
*/}}
{{- define "authz-policy-admin.validateValues" -}}
{{/*
to_millicores reads cores, such as 1 or 0.5, and millicores, such as 500m. A
quantity in another unit, such as 500000u, converts to 0, which would refuse a
positive request below and render a CPU target of 0 from a limit.
*/}}
{{- range list "CPU_REQUEST" "CPU_LIMIT" -}}
{{- if not (regexMatch "^([0-9]+(\\.[0-9]*)?|\\.[0-9]+)m?$" (toString (index $.Values .))) -}}
{{- fail (printf "%s is %v: the HorizontalPodAutoscaler reads CPU only in cores, such as 1 or 0.5, or in millicores, such as 500m." . (index $.Values .)) -}}
{{- end -}}
{{- end -}}
{{/*
The autoscaler's CPU target is a share of CPU_REQUEST. A request of 0 is valid
for the Pod, and the template renders it while the autoscaler is off.
*/}}
{{- if and .Values.HPA_ENABLED (eq (float64 (include "to_millicores" .Values.CPU_REQUEST)) 0.0) -}}
{{- fail "HPA_ENABLED=true requires CPU_REQUEST above 0: the autoscaler's CPU target is a share of CPU_REQUEST. Set CPU_REQUEST above 0, or set HPA_ENABLED to false." -}}
{{- end -}}
{{/*
The template renders maxReplicas from HPA_MAX_REPLICAS with no default, and the
API server rejects an autoscaler without one. minReplicas falls back to
REPLICAS and the target to 75, so this is the one key an enabled autoscaler
cannot do without; every resource profile sets it.
*/}}
{{- if and .Values.HPA_ENABLED (not (hasKey .Values "HPA_MAX_REPLICAS")) -}}
{{- fail "HPA_ENABLED=true requires HPA_MAX_REPLICAS: maxReplicas has no default in the platform's HorizontalPodAutoscaler template, and the API server rejects an autoscaler without it. The resource profiles set it." -}}
{{- end -}}
{{/*
The template renders a scaling policy whenever its *_VALUE is set and takes
the period as 0 when *_PERIOD_SECONDS is not, which leaves periodSeconds empty
in the render. The API server rejects that, with the autoscaler enabled or
not, since the policies render either way.
*/}}
{{- range list "HPA_SCALING_UP_PODS" "HPA_SCALING_UP_PERCENT" "HPA_SCALING_DOWN_PODS" "HPA_SCALING_DOWN_PERCENT" -}}
{{- if and (index $.Values (printf "%s_VALUE" .)) (not (hasKey $.Values (printf "%s_PERIOD_SECONDS" .))) -}}
{{- fail (printf "%s_VALUE is set without %s_PERIOD_SECONDS: the platform's HorizontalPodAutoscaler template then renders the policy with an empty periodSeconds, which the API server rejects." . .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
