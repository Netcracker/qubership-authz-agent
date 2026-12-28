{{/*
The name of the Secret that holds the connection properties of the database:
AUTHZ_POLICY_ADMIN_DATABASE_SECRET where it is set, and otherwise the Secret
that the DatabaseSecretClaim of database.yaml asks the DBaaS Operator to write.
*/}}
{{- define "authz-policy-admin.databaseSecret" -}}
{{- .Values.AUTHZ_POLICY_ADMIN_DATABASE_SECRET | default (printf "%s-postgresql-service-default-credentials" .Values.SERVICE_NAME) -}}
{{- end -}}

{{/*
Escapes literal '$' as '$$' for Kubernetes container env[].value so kubelet
does not expand $(VAR) references or collapse '$$'.
*/}}
{{- define "authz-policy-admin.escapeEnv" -}}
{{- . | toString | replace "$" "$$" -}}
{{- end -}}

{{/*
Joins a base URL and a path, stripping at most one trailing slash from the base
so significant double slashes are preserved (matching authz-agent and ADR-0096 R19).
*/}}
{{- define "authz-policy-admin.joinURL" -}}
{{- $base := trimSuffix "/" (index . 0 | toString) -}}
{{- $path := regexReplaceAll "^/+" (index . 1 | toString) "" -}}
{{- printf "%v/%v" $base $path -}}
{{- end -}}

{{/*
authz-policy-admin.m2mAuthMode returns M2M_AUTH_MODE in lowercase, or legacy
when unset or empty.
*/}}
{{- define "authz-policy-admin.m2mAuthMode" -}}
{{- .Values.M2M_AUTH_MODE | default "legacy" | toString | lower -}}
{{- end -}}

{{/*
authz-policy-admin.tenantManagerURL returns AUTHZ_TENANT_MANAGER_URL, falling
back to the documented chart default when a null override deletes the key.
*/}}
{{- define "authz-policy-admin.tenantManagerURL" -}}
{{- if kindIs "invalid" .Values.AUTHZ_TENANT_MANAGER_URL -}}
http://tenant-manager:8080
{{- else -}}
{{- .Values.AUTHZ_TENANT_MANAGER_URL | toString -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.tenantManagerEnabled prints "true" when
authz-policy-admin.tenantManagerURL (which defaults to
http://tenant-manager:8080 when deleted via null) is non-empty after trimming
whitespace, and nothing otherwise.
*/}}
{{- define "authz-policy-admin.tenantManagerEnabled" -}}
{{- if ne (include "authz-policy-admin.tenantManagerURL" . | trim) "" -}}
true
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.clientCredentialsTokenURL returns the OAuth2 token endpoint
used when tenant-manager translation is enabled and M2M_AUTH_MODE is legacy
(ADR-0096 R19).
*/}}
{{- define "authz-policy-admin.clientCredentialsTokenURL" -}}
{{- if .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL -}}
{{- .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL -}}
{{- else -}}
{{- include "authz-policy-admin.joinURL" (list (required "IDENTITY_PROVIDER_URL must be set" .Values.IDENTITY_PROVIDER_URL) "/auth/realms/cloud-common/protocol/openid-connect/token") -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.idpIssuerTemplate returns the effective issuerTemplate for
the identity-provider provider (ADR-0105 R3).
*/}}
{{- define "authz-policy-admin.idpIssuerTemplate" -}}
{{- if .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE -}}
{{- .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE -}}
{{- else -}}
{{- include "authz-policy-admin.joinURL" (list (required "IDENTITY_PROVIDER_URL must be set" .Values.IDENTITY_PROVIDER_URL) "/auth/realms/{realm}") -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.idpJWKSURI returns the effective jwksUri for the
identity-provider provider (ADR-0105 R3).
*/}}
{{- define "authz-policy-admin.idpJWKSURI" -}}
{{- if .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI -}}
{{- .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI -}}
{{- else -}}
{{- include "authz-policy-admin.joinURL" (list (required "IDENTITY_PROVIDER_URL must be set" .Values.IDENTITY_PROVIDER_URL) "/auth/realms/{realm}/protocol/openid-connect/certs") -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.kubernetesTokenEnabled prints "true" unless
AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED is explicitly false. Removing the key
via a null override preserves the documented true default.
*/}}
{{- define "authz-policy-admin.kubernetesTokenEnabled" -}}
{{- if kindIs "invalid" .Values.AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED -}}
true
{{- else if .Values.AUTHZ_PROVIDERS_KUBERNETES_TOKEN_ENABLED -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.providersJSON renders providers.json for /etc/authz/providers
(ADR-0104, ADR-0105 R2, R3, R5, R6, R15, R16, R17).
*/}}
{{- define "authz-policy-admin.providersJSON" -}}
{{- $readiness := list "cloud-common" -}}
{{- if not (kindIs "invalid" .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS) -}}
{{- $readiness = .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS -}}
{{- end -}}
{{- $idp := dict
      "type" "realms"
      "issuerTemplate" (include "authz-policy-admin.idpIssuerTemplate" .)
      "jwksUri" (include "authz-policy-admin.idpJWKSURI" .)
      "audience" (dict "mode" "ignore")
      "readinessRealms" $readiness -}}
{{- $k8s := dict
      "type" "single"
      "issuer" .Values.AUTHZ_PROVIDERS_KUBERNETES_ISSUER
      "jwksUri" .Values.AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI -}}
{{- if eq (include "authz-policy-admin.kubernetesTokenEnabled" .) "true" -}}
{{- $_ := set $k8s "jwksBearerTokenFile" "/var/run/secrets/tokens/apiserver/token" -}}
{{- end -}}
{{- dict "providers" (dict "identity-provider" $idp "kubernetes" $k8s) | toPrettyJson -}}
{{- end -}}

{{/*
authz-policy-admin.validateBracketedIPv6 validates a bracketed IPv6 literal
with optional %25<zone> (matching RFC 4291 / Go netip.ParseAddr).
Arguments: (list key interior contextMessage)
*/}}
{{- define "authz-policy-admin.validateBracketedIPv6" -}}
{{- $key := index . 0 -}}
{{- $interior := index . 1 | toString -}}
{{- $ctx := index . 2 -}}
{{- $addr := $interior -}}
{{- if contains "%25" $interior -}}
{{- $zParts := regexSplit "%25" $interior 2 -}}
{{- $addr = index $zParts 0 -}}
{{- $zone := index $zParts 1 -}}
{{- if not (regexMatch "^(?:[!$&'()*+,.:;=<>\x22A-Za-z0-9_~-]|%(?:2[0-24-9A-Ea-e]|3[0-9A-Ea-e]|4[1-9A-Fa-f]|5[0-9AaBbDdFf]|6[1-9A-Fa-f]|7[0-9AaEe]))+$" $zone) -}}
{{- fail (printf "%v has an invalid bracketed IPv6 zone.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- if contains "%" $addr -}}
{{- fail (printf "%v has an invalid percent-escape in its bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- $v4re := "^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$" -}}
{{- $hre := "^[0-9A-Fa-f]{1,4}$" -}}
{{- $halves := splitList "::" $addr -}}
{{- if gt (len $halves) 2 -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- $compressed := eq (len $halves) 2 -}}
{{- $groups := 0 -}}
{{- if not $compressed -}}
{{- $parts := splitList ":" $addr -}}
{{- $lastIdx := sub (len $parts) 1 -}}
{{- range $i, $p := $parts -}}
{{- if and (eq $i $lastIdx) (regexMatch $v4re $p) -}}
{{- $groups = add $groups 2 -}}
{{- else if regexMatch $hre $p -}}
{{- $groups = add $groups 1 -}}
{{- else -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- if ne $groups 8 -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- else -}}
{{- $left := index $halves 0 -}}
{{- $right := index $halves 1 -}}
{{- if ne $left "" -}}
{{- range $p := splitList ":" $left -}}
{{- if not (regexMatch $hre $p) -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- $groups = add $groups 1 -}}
{{- end -}}
{{- end -}}
{{- if ne $right "" -}}
{{- $rParts := splitList ":" $right -}}
{{- $rLast := sub (len $rParts) 1 -}}
{{- range $i, $p := $rParts -}}
{{- if and (eq $i $rLast) (regexMatch $v4re $p) -}}
{{- $groups = add $groups 2 -}}
{{- else if regexMatch $hre $p -}}
{{- $groups = add $groups 1 -}}
{{- else -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if gt $groups 7 -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.validateHTTPURL validates an HTTP or HTTPS URL without
userinfo, query, or fragment, and with a numeric port in 1..65535 when a port
is present. Never includes the raw value in the error message because a URL can
carry credentials.
Arguments: (list key raw contextMessage)
*/}}
{{- define "authz-policy-admin.validateHTTPURL" -}}
{{- $key := index . 0 -}}
{{- $raw := index . 1 | toString -}}
{{- $ctx := index . 2 -}}
{{- if not (regexMatch "^[A-Za-z0-9._~:/\\[\\]@!$&'()*+,;=%-]+$" $raw) -}}
{{- fail (printf "%v contains characters not allowed in an RFC 3986 HTTP URL (or whitespace, query, or fragment).%v Set it to a plain http or https URL without userinfo, query, or fragment." $key $ctx) -}}
{{- end -}}
{{- if regexMatch "%([^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)" $raw -}}
{{- fail (printf "%v contains an invalid percent-encoding escape.%v" $key $ctx) -}}
{{- end -}}
{{- if not (regexMatch "^(?i)https?://" $raw) -}}
{{- fail (printf "%v must use an http or https scheme.%v" $key $ctx) -}}
{{- end -}}
{{- if or (contains "?" $raw) (contains "#" $raw) -}}
{{- fail (printf "%v must not contain a query string or fragment.%v" $key $ctx) -}}
{{- end -}}
{{- $afterScheme := regexReplaceAll "^(?i)https?://" $raw "" -}}
{{- $authority := index (splitList "/" $afterScheme) 0 -}}
{{- if or (eq $authority "") (contains "@" $authority) -}}
{{- fail (printf "%v must have a host and must not contain userinfo.%v" $key $ctx) -}}
{{- end -}}
{{- $host := $authority -}}
{{- $port := "" -}}
{{- $hasPort := false -}}
{{- if hasPrefix "[" $authority -}}
{{- if not (regexMatch "^\\[[^\\[\\]]+\\](:[^\\[\\]]*)?$" $authority) -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- $brParts := splitList "]" (trimPrefix "[" $authority) -}}
{{- if ne (len $brParts) 2 -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host.%v" $key $ctx) -}}
{{- end -}}
{{- include "authz-policy-admin.validateBracketedIPv6" (list $key (index $brParts 0) $ctx) -}}
{{- $rest := index $brParts 1 -}}
{{- if ne $rest "" -}}
{{- $hasPort = true -}}
{{- $port = trimPrefix ":" $rest -}}
{{- end -}}
{{- else if contains ":" $authority -}}
{{- $parts := splitList ":" $authority -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "%v has an invalid host or port.%v" $key $ctx) -}}
{{- end -}}
{{- $host = index $parts 0 -}}
{{- $port = index $parts 1 -}}
{{- $hasPort = true -}}
{{- end -}}
{{- if not (hasPrefix "[" $authority) -}}
{{- if regexMatch "[\\[\\]]" $host -}}
{{- fail (printf "%v has an invalid host containing brackets.%v" $key $ctx) -}}
{{- end -}}
{{- if regexMatch "%(?:[013-7][0-9A-Fa-f]|2[0-46-9A-Fa-f])" $host -}}
{{- fail (printf "%v has an invalid percent-encoding escape in its host.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- if eq $host "" -}}
{{- fail (printf "%v must have a host.%v" $key $ctx) -}}
{{- end -}}
{{- if $hasPort -}}
{{- if not (regexMatch "^[1-9][0-9]*$" $port) -}}
{{- fail (printf "%v has a non-numeric, empty, or leading-zero port.%v" $key $ctx) -}}
{{- end -}}
{{- $pnum := int64 $port -}}
{{- if or (lt $pnum 1) (gt $pnum 65535) -}}
{{- fail (printf "%v port must be between 1 and 65535.%v" $key $ctx) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
authz-policy-admin.validateProviderURL checks a provider URL or template
against the rules of internal/token/keys/config.go (checkURL / checkJWKSURI).
Arguments: (list key raw isTemplate schemeMode)
  schemeMode: "any" | "httpOrHttps" | "https"
*/}}
{{- define "authz-policy-admin.validateProviderURL" -}}
{{- $key := index . 0 -}}
{{- $raw := index . 1 | toString -}}
{{- $isTemplate := index . 2 -}}
{{- $schemeMode := index . 3 -}}
{{- if not (regexMatch "^[\\x21-\\x7e]+$" $raw) -}}
{{- fail (printf "%v must contain only printable ASCII characters without spaces." $key) -}}
{{- end -}}
{{- if eq $schemeMode "https" -}}
{{- if not (regexMatch "^(?i)https://" $raw) -}}
{{- fail (printf "%v must use an https URL." $key) -}}
{{- end -}}
{{- else if eq $schemeMode "httpOrHttps" -}}
{{- if not (regexMatch "^(?i)https?://" $raw) -}}
{{- fail (printf "%v must use an http or https URL." $key) -}}
{{- end -}}
{{- else -}}
{{- if not (regexMatch "^[A-Za-z][A-Za-z0-9+.-]*://" $raw) -}}
{{- fail (printf "%v must be an absolute URL with a valid scheme and ://." $key) -}}
{{- end -}}
{{- end -}}
{{- $afterScheme := regexReplaceAll "^[A-Za-z][A-Za-z0-9+.-]*://" $raw "" -}}
{{- if or (eq $afterScheme "") (regexMatch "^[/?#]" $afterScheme) -}}
{{- fail (printf "%v must include a host." $key) -}}
{{- end -}}
{{- $authority := index (regexSplit "[/?#]" $afterScheme 2) 0 -}}
{{- $hostPort := $authority -}}
{{- if contains "@" $authority -}}
{{- $authParts := splitList "@" $authority -}}
{{- $hostPort = index $authParts (sub (len $authParts) 1) -}}
{{- $userinfo := trimSuffix (printf "@%v" $hostPort) $authority -}}
{{- if not (regexMatch "^[A-Za-z0-9._~:!$&'()*+,;=%-]*$" $userinfo) -}}
{{- fail (printf "%v contains invalid userinfo characters." $key) -}}
{{- end -}}
{{- end -}}
{{- if or (eq $hostPort "") (hasPrefix ":" $hostPort) -}}
{{- fail (printf "%v must include a host name." $key) -}}
{{- end -}}
{{- if hasPrefix "[" $hostPort -}}
{{- if not (regexMatch "^\\[[^\\[\\]]+\\](:[0-9]*)?$" $hostPort) -}}
{{- fail (printf "%v has an invalid bracketed IPv6 host or port." $key) -}}
{{- end -}}
{{- $brParts := splitList "]" (trimPrefix "[" $hostPort) -}}
{{- include "authz-policy-admin.validateBracketedIPv6" (list $key (index $brParts 0) "") -}}
{{- else -}}
{{- $hpParts := splitList ":" $hostPort -}}
{{- if gt (len $hpParts) 2 -}}
{{- fail (printf "%v has an invalid host or port." $key) -}}
{{- end -}}
{{- $hpHost := index $hpParts 0 -}}
{{- if or (eq $hpHost "") (regexMatch "[\\[\\]\\\\^`{|}]" $hpHost) -}}
{{- fail (printf "%v has an invalid host name." $key) -}}
{{- end -}}
{{- if regexMatch "%(?:[013-7][0-9A-Fa-f]|2[0-46-9A-Fa-f])" $hpHost -}}
{{- fail (printf "%v has an invalid percent-encoding escape in its host." $key) -}}
{{- end -}}
{{- if eq (len $hpParts) 2 -}}
{{- if not (regexMatch "^[0-9]*$" (index $hpParts 1)) -}}
{{- fail (printf "%v has a non-numeric port." $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if contains "#" $raw -}}
{{- fail (printf "%v must not contain a fragment (#)." $key) -}}
{{- end -}}
{{- $beforeQuery := index (splitList "?" $raw) 0 -}}
{{- if $isTemplate -}}
{{- $beforeQuery = replace "{realm}" "realm" $beforeQuery -}}
{{- end -}}
{{- if regexMatch "%([^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)" $beforeQuery -}}
{{- fail (printf "%v contains an invalid percent-encoding escape." $key) -}}
{{- end -}}
{{- if $isTemplate -}}
{{- $parts := splitList "{realm}" $raw -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "%v must contain {realm} exactly once as a whole path segment." $key) -}}
{{- end -}}
{{- $outside := printf "%v%v" (index $parts 0) (index $parts 1) -}}
{{- if or (contains "{" $outside) (contains "}" $outside) -}}
{{- fail (printf "%v must not contain '{' or '}' outside {realm}." $key) -}}
{{- end -}}
{{- $noQuery := index (splitList "?" $afterScheme) 0 -}}
{{- $slashIdx := len (index (splitList "/" $noQuery) 0) -}}
{{- if ge $slashIdx (len $noQuery) -}}
{{- fail (printf "%v must place {realm} as a whole path segment (/{realm} or /{realm}/)." $key) -}}
{{- end -}}
{{- $pathPart := substr $slashIdx (len $noQuery) $noQuery -}}
{{- if not (regexMatch "/\\{realm\\}(/|$)" $pathPart) -}}
{{- fail (printf "%v must place {realm} as a whole path segment (/{realm} or /{realm}/)." $key) -}}
{{- end -}}
{{- else -}}
{{- if or (contains "{" $raw) (contains "}" $raw) -}}
{{- fail (printf "%v must not contain '{' or '}'." $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Checks the values read by the HorizontalPodAutoscaler, Deployment, and
providers ConfigMap. Included at the top of horizontalpodautoscaler.yaml,
deployment.yaml, and providers-configmap.yaml so refused combinations fail with
a clear message before any template reads them.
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

{{- $tmEnabled := eq (include "authz-policy-admin.tenantManagerEnabled" .) "true" -}}
{{- $mode := include "authz-policy-admin.m2mAuthMode" . -}}

{{- if $tmEnabled -}}
{{- include "authz-policy-admin.validateHTTPURL" (list "AUTHZ_TENANT_MANAGER_URL" (include "authz-policy-admin.tenantManagerURL" .) "") -}}
{{- if not (or (eq $mode "legacy") (eq $mode "hybrid") (eq $mode "k8s")) -}}
{{- fail (printf "M2M_AUTH_MODE %v is not supported; use legacy, hybrid, or k8s." (quote $mode)) -}}
{{- end -}}
{{- $defTenant := .Values.AUTHZ_DEFAULT_TENANT | default "" | toString -}}
{{- if and (ne $defTenant "") (not (regexMatch "^[A-Za-z0-9._-]{1,128}$" $defTenant)) -}}
{{- fail "AUTHZ_DEFAULT_TENANT must match ^[A-Za-z0-9._-]{1,128}$ when AUTHZ_TENANT_MANAGER_URL is set." -}}
{{- end -}}
{{- if and (eq $mode "legacy") .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL -}}
{{- include "authz-policy-admin.validateHTTPURL" (list "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL" .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL " While AUTHZ_TENANT_MANAGER_URL is set and M2M_AUTH_MODE is legacy, the chart passes it as the OAuth2 token endpoint.") -}}
{{- end -}}
{{- if and (eq $mode "legacy") (not (kindIs "invalid" .Values.AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS)) -}}
{{- $renew := int64 .Values.AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS -}}
{{- if or (lt $renew 0) (gt $renew 9223372036) -}}
{{- fail "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS must be between 0 and 9223372036." -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- $defTenant := .Values.AUTHZ_DEFAULT_TENANT | default "" | toString -}}
{{- if and (ne $defTenant "") (or (gt (len $defTenant) 128) (regexMatch "\\p{Cc}" $defTenant)) -}}
{{- fail "AUTHZ_DEFAULT_TENANT must be at most 128 UTF-8 bytes without control characters when AUTHZ_TENANT_MANAGER_URL is empty." -}}
{{- end -}}
{{- end -}}

{{- $idpUses := list -}}
{{- if not .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE -}}
{{- $idpUses = append $idpUses "While AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE is empty, the chart derives identity-provider issuerTemplate from it." -}}
{{- end -}}
{{- if not .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI -}}
{{- $idpUses = append $idpUses "While AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI is empty, the chart derives identity-provider jwksUri from it." -}}
{{- end -}}
{{- if and $tmEnabled (eq $mode "legacy") (not .Values.AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL) -}}
{{- $idpUses = append $idpUses "While AUTHZ_TENANT_MANAGER_URL is set, M2M_AUTH_MODE is legacy, and AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is empty, the chart derives AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL from it." -}}
{{- end -}}
{{- if $idpUses -}}
{{- $idpURL := .Values.IDENTITY_PROVIDER_URL | default "" | toString -}}
{{- if eq $idpURL "" -}}
{{- fail (printf "IDENTITY_PROVIDER_URL is empty. %s Set it to the base http or https URL of the identity provider without a realm, such as http://identity-provider:8080." (join " " $idpUses)) -}}
{{- end -}}
{{- include "authz-policy-admin.validateHTTPURL" (list "IDENTITY_PROVIDER_URL" $idpURL (printf " %s" (join " " $idpUses))) -}}
{{- end -}}

{{- if .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE -}}
{{- include "authz-policy-admin.validateProviderURL" (list "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE" .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_ISSUER_TEMPLATE true "any") -}}
{{- end -}}
{{- if .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI -}}
{{- include "authz-policy-admin.validateProviderURL" (list "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI" .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_JWKS_URI true "httpOrHttps") -}}
{{- end -}}

{{- $k8sIssuer := .Values.AUTHZ_PROVIDERS_KUBERNETES_ISSUER | default "" | toString -}}
{{- if eq $k8sIssuer "" -}}
{{- fail "AUTHZ_PROVIDERS_KUBERNETES_ISSUER must not be empty." -}}
{{- end -}}
{{- include "authz-policy-admin.validateProviderURL" (list "AUTHZ_PROVIDERS_KUBERNETES_ISSUER" $k8sIssuer false "any") -}}

{{- $k8sJWKS := .Values.AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI | default "" | toString -}}
{{- if eq $k8sJWKS "" -}}
{{- fail "AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI must not be empty." -}}
{{- end -}}
{{- include "authz-policy-admin.validateProviderURL" (list "AUTHZ_PROVIDERS_KUBERNETES_JWKS_URI" $k8sJWKS false "https") -}}

{{- if not (kindIs "invalid" .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS) -}}
{{- $seenRealms := dict -}}
{{- range .Values.AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS -}}
{{- $realm := toString . -}}
{{- if or (eq $realm "") (gt (len $realm) 255) (eq $realm ".") (eq $realm "..") (regexMatch "[/?#\\p{Cc}]" $realm) -}}
{{- fail (printf "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS contains invalid realm name %v." (quote $realm)) -}}
{{- end -}}
{{- $_ := set $seenRealms $realm true -}}
{{- end -}}
{{- if gt (len $seenRealms) 1000 -}}
{{- fail (printf "AUTHZ_PROVIDERS_IDENTITY_PROVIDER_READINESS_REALMS names %d distinct realms, exceeding the maximum of 1000 cached realms (ADR-0091 R34)." (len $seenRealms)) -}}
{{- end -}}
{{- end -}}

{{/*
Reject overlapping effective issuers between identity-provider and kubernetes
(ADR-0104 R17, internal/token/keys/config.go overlap). Matches url.PathUnescape
plus checkRealmName semantics: decoded UTF-8 byte length 1..255, not "." or
"..", and no '/', '?', '#', or Unicode Cc characters.
*/}}
{{- $effIdpIssuer := include "authz-policy-admin.idpIssuerTemplate" . -}}
{{- $tplParts := splitList "{realm}" $effIdpIssuer -}}
{{- $prefix := index $tplParts 0 -}}
{{- $suffix := index $tplParts 1 -}}
{{- if and (hasPrefix $prefix $k8sIssuer) (hasSuffix $suffix $k8sIssuer) (gt (len $k8sIssuer) (add (len $prefix) (len $suffix))) -}}
{{- $mid := trimSuffix $suffix (trimPrefix $prefix $k8sIssuer) -}}
{{- $validDecodedRealm := regexMatch "^(?:[^%/?#\\p{Cc}]|%(?:2[0-24-9A-Ea-e]|3[0-9A-Ea-e]|[4-6][0-9A-Fa-f]|7[0-9A-Ea-e])|%(?:[Cc]2%[AaBb][0-9A-Fa-f]|(?:[Cc][3-9A-Fa-f]|[Dd][0-9A-Fa-f])%[89ABab][0-9A-Fa-f])|%(?:[Ee]0%[AaBb][0-9A-Fa-f]|[Ee][1-9A-Ca-cEeFf]%[89ABab][0-9A-Fa-f]|[Ee][Dd]%[89][0-9A-Fa-f])%[89ABab][0-9A-Fa-f]|%(?:[Ff]0%[9ABab][0-9A-Fa-f]|[Ff][1-3]%[89ABab][0-9A-Fa-f]|[Ff]4%8[0-9A-Fa-f])%[89ABab][0-9A-Fa-f]%[89ABab][0-9A-Fa-f])+$" $mid -}}
{{- $isDotSegment := regexMatch "^(\\.|%2[Ee]){1,2}$" $mid -}}
{{- $decodedLen := sub (len $mid) (mul 2 (len (regexFindAll "%[0-9A-Fa-f]{2}" $mid -1))) -}}
{{- if and $validDecodedRealm (not $isDotSegment) (ge $decodedLen 1) (le $decodedLen 255) -}}
{{- fail (printf "effective AUTHZ_PROVIDERS_KUBERNETES_ISSUER %v overlaps effective identity-provider issuerTemplate %v; no token iss may match both providers (ADR-0104 R17)." (quote $k8sIssuer) (quote $effIdpIssuer)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
