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
verifies the same way. authz-agent.validateValues refuses an
IDENTITY_PROVIDER_URL that is empty or has no http or https scheme or no host.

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
{{- $base := .Values.IDENTITY_PROVIDER_URL | default "" | toString | trimSuffix "/" -}}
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
authz-agent.identityProviderFile is the provider file of the provider
identity-provider (authz-agent-ADR-0105 R3, R15, R16). An issuerTemplate or a
jwksUri that the values leave out is derived from IDENTITY_PROVIDER_URL, never
from the other one.
*/}}
{{- define "authz-agent.identityProviderFile" -}}
{{- $values := index (.Values.trustedProviders | default dict) "identity-provider" | default dict -}}
{{- $realm := printf "%v/auth/realms/{realm}" (.Values.IDENTITY_PROVIDER_URL | default "" | toString | trimSuffix "/") -}}
{{- if not (kindIs "slice" $values.readinessRealms) -}}
{{- fail (printf "trustedProviders.identity-provider.readinessRealms must be a list of realm names, or [] to wait for no realm; got %s" ($values.readinessRealms | toJson)) -}}
{{- end -}}
{{- $provider := dict
      "type" "realms"
      "issuerTemplate" ($values.issuerTemplate | default $realm)
      "jwksUri" ($values.jwksUri | default (printf "%v/protocol/openid-connect/certs" $realm))
      "readinessRealms" $values.readinessRealms
      "audience" (dict "mode" "ignore") -}}
{{- dict "providers" (dict "identity-provider" $provider) | toPrettyJson -}}
{{- end -}}

{{/*
authz-agent.kubernetesProviderFile is the provider file of the provider
kubernetes (authz-agent-ADR-0105 R5, R6). It names the file of the Pod's token
for the API server unless jwksAuthentication is none.
*/}}
{{- define "authz-agent.kubernetesProviderFile" -}}
{{- $values := (.Values.trustedProviders | default dict).kubernetes | default dict -}}
{{- $provider := dict
      "type" "single"
      "issuer" (required "trustedProviders.kubernetes.issuer must be the iss of the tokens that the API server signs, such as https://kubernetes.default.svc.cluster.local" $values.issuer)
      "jwksUri" (required "trustedProviders.kubernetes.jwksUri must be the address of the API server's keys, such as https://kubernetes.default.svc/openid/v1/jwks" $values.jwksUri) -}}
{{- if eq (toString $values.jwksAuthentication) "serviceAccountToken" -}}
{{- $_ := set $provider "jwksBearerTokenFile" "/var/run/secrets/tokens/kubernetes/token" -}}
{{- else if ne (toString $values.jwksAuthentication) "none" -}}
{{- fail (printf "trustedProviders.kubernetes.jwksAuthentication must be serviceAccountToken or none, got %s" ($values.jwksAuthentication | toJson)) -}}
{{- end -}}
{{- dict "providers" (dict "kubernetes" $provider) | toPrettyJson -}}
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

These go to port 8080, the agent's public listener, which returns the decision
of each check route in the response shape of that route.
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

Note on M2M_AUTH_MODE=legacy, the default: The Secret
'{{ .Values.SERVICE_NAME }}-client-credentials' MUST exist before helm install.
It is provisioned externally by the platform (security-scripts or manual creation
with label core.netcracker.com/secret-type=m2m). If the Secret is missing, the
kubelet does not start the agent's container, and the Pod stays in
ContainerCreating. Helm cannot verify Secret existence at template time. In
hybrid and k8s the chart does not mount the Secret (authz-agent-ADR-0096 R20).
*/}}
{{/*
authz-agent.m2mAuthMode is M2M_AUTH_MODE in lowercase, and legacy where the
key is absent or empty. The values schema limits it to legacy, hybrid, and k8s.
The agent reads the value without regard to case, and the Deployment passes it
this helper's result, so an install that skips the schema still gets one mode
in the chart and in the agent.
*/}}
{{- define "authz-agent.m2mAuthMode" -}}
{{- .Values.M2M_AUTH_MODE | default "legacy" | toString | lower -}}
{{- end -}}

{{/*
authz-agent.clientCredentialsTokenURL is the token endpoint of the agent's
client credentials token (authz-agent-ADR-0096 R19): the value
AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL where it is set, and otherwise
IDENTITY_PROVIDER_URL, less one trailing slash, followed by the token path of
the realm cloud-common.
*/}}
{{- define "authz-agent.clientCredentialsTokenURL" -}}
{{- if .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL -}}
{{- .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL -}}
{{- else -}}
{{- .Values.IDENTITY_PROVIDER_URL | default "" | toString | trimSuffix "/" -}}/auth/realms/cloud-common/protocol/openid-connect/token
{{- end -}}
{{- end -}}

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
{{/*
The chart builds two values from IDENTITY_PROVIDER_URL. With M2M_AUTH_MODE
legacy and AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL empty, the Deployment sets
AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL to it followed by the token path of the
realm cloud-common, whatever AUTHZ_TRUSTED_PROVIDERS holds. With
AUTHZ_TRUSTED_PROVIDERS empty, the trusted-providers ConfigMap gets the issuer
`<base>/auth/realms/<realm>` for each realm in AUTHZ_IDP_REALMS, whatever
M2M_AUTH_MODE is. Where the chart builds either one, this check
refuses a value that is empty or has no http or https scheme or no host. The
message has one sentence for each value built, naming the setting that makes the
chart build it.

The agent refuses such a token endpoint when it starts, with an error that names
AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL, which the operator did not set when the
chart builds it, so this check names IDENTITY_PROVIDER_URL instead. Like that error, the
check leaves the value out of the message, because a URL can hold a password.
The agent accepts such an issuer and fails its discovery, so the provider never
bootstraps. A generated cloud-common provider is marked required, and without it
the agent returns 503 on /health and /ready.

The scheme and the host are read with regexMatch, which returns false for a
value it does not match and never stops the render with an error. urlParse would
stop the render on any value Go's url.Parse refuses, such as 10.0.0.5:8080, with
an error that names no chart value and quotes the input.

The host follows `//` and an optional user that ends at `@`. It is either any
text in brackets, which is how an IPv6 address is written, or a name without
brackets. An optional `:port` may follow either form. Any other value with an
http or https scheme and a host renders. In a token endpoint, the agent refuses
at start a user, a query, a fragment, a port outside 1 to 65535, or a character
outside RFC 3986, such as a newline. The agent does not check an issuer at
start, and the discovery of an issuer with a port that is not a number, or with
a newline, fails.
*/}}
{{- $uses := list -}}
{{- if and (eq (include "authz-agent.m2mAuthMode" .) "legacy") (not .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL) -}}
{{- $uses = append $uses "While M2M_AUTH_MODE is legacy and AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is empty, the chart builds the agent's token endpoint AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL from it." -}}
{{- end -}}
{{- if and (not .Values.AUTHZ_TRUSTED_PROVIDERS) .Values.AUTHZ_IDP_REALMS -}}
{{- $uses = append $uses "While AUTHZ_TRUSTED_PROVIDERS is empty, its default, the chart builds the issuer of each realm in AUTHZ_IDP_REALMS from it." -}}
{{- end -}}
{{- if $uses -}}
{{- $idp := .Values.IDENTITY_PROVIDER_URL | default "" | toString -}}
{{- $problem := "" -}}
{{- if not $idp -}}
{{- $problem = "is empty" -}}
{{- else if not (regexMatch "^(?i)https?:" $idp) -}}
{{- $problem = "has no http or https scheme" -}}
{{- else if not (regexMatch "^(?is)https?://([^/?#]*@)?(\\[[^\\]/?#@]+\\]|[^:/?#@\\[\\]]+)(:[^/?#@]*)?([/?#].*)?$" $idp) -}}
{{- $problem = "has no host" -}}
{{- end -}}
{{- if $problem -}}
{{- fail (printf "IDENTITY_PROVIDER_URL %s. %s Set it to an http or https URL with a host: the base URL of the platform identity provider, without a realm, such as http://identity-provider:8080." $problem (join " " $uses)) -}}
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
