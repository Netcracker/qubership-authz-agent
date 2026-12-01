{{/*
Policy pull source for the agent's pull loop: AUTHZ_PAP_CLIENT_SOURCE_URL with a
trailing slash removed. The puller composes the request URL by plain string
concatenation (components/authz-agent/internal/pull/pull.go), so an operator's
trailing slash would produce `//access/v3/config/policySets`. Empty stays
empty, which leaves the pull loop off.
*/}}
{{- define "authz-agent.papSourceURL" -}}
{{- if .Values.AUTHZ_PAP_CLIENT_SOURCE_URL -}}
{{- trimSuffix "/" .Values.AUTHZ_PAP_CLIENT_SOURCE_URL -}}
{{- end -}}
{{- end -}}

{{/*
Trusted providers (authz-agent-ADR-0075).

When AUTHZ_TRUSTED_PROVIDERS is set it wins outright — an operator naming their
own providers has decided something the chart cannot second-guess.

When it is empty the list is built from the platform's own convention rather
than left empty: the IdP base URL comes from IDENTITY_PROVIDER_URL and the
issuer is composed as `<base>/auth/realms/<realm>`, which is exactly what the
security libraries do (IdentityProviderConfig.java, security/token/keycloak.go).
The composed issuer is only the address to fetch keys from; the `iss` claim is
not checked at all any more, so a realm reached through a gateway hostname
verifies the same way.

`cloud-common` — the platform M2M realm — is the one entry marked required, so a
Pod that cannot reach it does not report Ready. The rest are optional because
most namespaces genuinely do not have them. No entry carries `audiences`: a
generated provider accepts any token its realm's keys signed, and separating
external subjects from internal ones is left to policies and roles.
*/}}
{{- define "authz-agent.trustedProviders" -}}
{{- if .Values.AUTHZ_TRUSTED_PROVIDERS -}}
{{- toJson .Values.AUTHZ_TRUSTED_PROVIDERS -}}
{{- else -}}
{{- $base := trimSuffix "/" (required "IDENTITY_PROVIDER_URL must not be empty when AUTHZ_TRUSTED_PROVIDERS is unset" .Values.IDENTITY_PROVIDER_URL) -}}
{{- $providers := list -}}
{{- range .Values.AUTHZ_IDP_REALMS -}}
{{- $entry := dict "id" . "issuer" (printf "%s/auth/realms/%s" $base .) -}}
{{- if eq . "cloud-common" -}}
{{- $_ := set $entry "required" true -}}
{{- end -}}
{{- $providers = append $providers $entry -}}
{{- end -}}
{{- toJson $providers -}}
{{- end -}}
{{- end -}}

{{/*
The bootstrap threshold that goes with the list above.

A generated list names four realms and most namespaces have one, so strict mode
would hold every Pod out of its Service on realms that were never expected to be
there. Readiness for a generated list is carried by the `required` marker on
cloud-common instead. An explicitly configured list keeps whatever the operator
set.
*/}}
{{- define "authz-agent.jwksBootstrapRequired" -}}
{{- if .Values.AUTHZ_TRUSTED_PROVIDERS -}}
{{- .Values.AUTHZ_JWKS_BOOTSTRAP_REQUIRED -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
The access-control-compatible check API, as far as this agent implements it.

Prefixes (not exact paths) on purpose — `/access/v1/check/resource` also covers
`/access/v1/check/resource/bulk` and `.../bulk/operations`, and `/preview/v1/check`
covers the preview bulk-operations route. This is the same prefix set
access-control registers on its public and private gateways, minus everything
this agent does not serve (its whole management surface).

These go to port 8080, the agent's public listener, which answers each legacy
route in the shape access-control's clients expect.
*/}}
{{- define "authz-agent.meshCheckRules" -}}
- match:
    prefix: /access/v1/check/resource
- match:
    prefix: /preview/v1/check
- match:
    prefix: /access/v2/check/resource
- match:
    prefix: /preview/v2/check
{{- end -}}

{{/*
Cross-value guards. These combinations render superficially valid manifests but
do nothing useful at runtime — they fail at template time instead.

Note on KUBERNETES_M2M_ENABLED=false (Keycloak mode): The Secret
'{{ .Values.SERVICE_NAME }}-client-credentials' MUST exist before helm install.
It is provisioned externally by the platform (security-scripts or manual creation
with label core.netcracker.com/secret-type=m2m; see docs/architecture.md §
"M2M Identity and Token Delivery"). If the Secret is missing, the agent cannot
obtain its M2M token, the pull loop never authenticates, and the Pod stays
NotReady indefinitely. Helm cannot verify Secret existence at template time.
*/}}
{{- define "authz-agent.validateValues" -}}
{{/*
The platform's HorizontalPodAutoscaler template renders maxReplicas from
HPA_MAX_REPLICAS with no default, and the API server rejects an autoscaler
without one. minReplicas falls back to REPLICAS and the target to 75, so this
is the one key an enabled autoscaler cannot do without; every resource profile
sets it.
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

{{/*
The platform's CPU quantity conversion, taken with its HorizontalPodAutoscaler
template: `350m` gives 350, `15` gives 15000.
*/}}
{{- define "to_millicores" -}}
  {{- $value := toString . -}}
  {{- if hasSuffix "m" $value -}}
    {{ trimSuffix "m" $value }}
  {{- else -}}
    {{ mulf $value 1000 }}
  {{- end -}}
{{- end -}}

{{/*
A whole number from the values, as decimal digits, for a setting the agent
reads as seconds or as a count. Takes (list "KEY" value). The schema types each
such key as an integer; this check holds where the schema is skipped, since
`int64` alone turns `30s` into 0, which the agent reads as "off" for the pull
and reload intervals. Helm reads a number in a values file as a float, so a
float without a fraction passes and prints without an exponent.
*/}}
{{- define "authz-agent.wholeNumber" -}}
{{- $key := index . 0 -}}
{{- $value := index . 1 -}}
{{- if or (kindIs "int" $value) (kindIs "int64" $value) -}}
{{- $value -}}
{{- else if and (kindIs "float64" $value) (eq $value (floor $value)) -}}
{{- int64 $value -}}
{{- else if and (kindIs "string" $value) (regexMatch "^-?[0-9]+$" $value) -}}
{{- $value -}}
{{- else -}}
{{- fail (printf "%s must be a whole number, such as 30; got %v" $key ($value | toJson)) -}}
{{- end -}}
{{- end -}}
