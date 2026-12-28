// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"authz-agent/components/authz-policy-admin/internal/access"
	"authz-agent/internal/tenant"
	"authz-agent/internal/token/m2m"
)

const (
	envPort        = "AUTHZ_POLICY_ADMIN_PORT"
	envLogLevel    = "LOG_LEVEL"
	envServiceName = "MICROSERVICE_NAME"
	envNamespace   = "MICROSERVICE_NAMESPACE"
	// envDefaultTenant names the default tenant, the tenant of a request that
	// names none.
	envDefaultTenant      = "AUTHZ_DEFAULT_TENANT"
	envManagerURL         = "AUTHZ_TENANT_MANAGER_URL"
	envTenantAdminRole    = "AUTHZ_TENANT_ADMIN_ROLE"
	envPolicyManagerRoles = "AUTHZ_POLICY_MANAGER_ROLES"
	envM2MAuthMode        = "M2M_AUTH_MODE"
	envClientTokenURL     = "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"
	envClientIDFile       = "AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE"
	envClientSecretFile   = "AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE"
	envClientRenewBefore  = "AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS"
)

const (
	legacyMode = "legacy"
	hybridMode = "hybrid"
	k8sMode    = "k8s"
)

// maxSeconds is the largest whole number of seconds that fits in a
// [time.Duration] without overflow.
const maxSeconds = math.MaxInt64 / int64(time.Second)

// settingsPrefix begins the name of every variable owned exclusively by
// authz-policy-admin.
const settingsPrefix = "AUTHZ_POLICY_ADMIN_"

// logLevels are the values LOG_LEVEL accepts, in lower case.
var logLevels = []string{"debug", "info", "warn", "error", "fatal"}

// authModes are the values M2M_AUTH_MODE accepts, in lower case (ADR-0096 R1, R3).
var authModes = []string{legacyMode, hybridMode, k8sMode}

// settings are the values of the variables in the table of the command's
// README.
type settings struct {
	// publicPort is the port of the public routes, in decimal digits.
	publicPort string
	// namespace is MICROSERVICE_NAMESPACE, used both by the DBaaS classifier
	// and as the service's own Kubernetes namespace (ADR-0094 R20).
	namespace string
	// defaultTenantName is the configured name of the default tenant
	// (AUTHZ_DEFAULT_TENANT, or tenant.DefaultName when unset).
	defaultTenantName string
	// managerURL is the validated AUTHZ_TENANT_MANAGER_URL, or "" when
	// default-tenant translation is disabled (ADR-0093 R14).
	managerURL string
	// tenantAdminRole is the realm role required for a tenant administrator
	// (ADR-0111 R6).
	tenantAdminRole string
	// policyManagerRoles are the configured policy-manager roles (ADR-0111 R7).
	policyManagerRoles []string
	// m2mMode is the normalized lowercase M2M_AUTH_MODE when managerURL is set.
	m2mMode string
	// m2m is the outgoing M2M token source configuration when managerURL is set
	// (ADR-0111 R5, ADR-0096).
	m2m m2m.Config
}

// tokenChoice returns the startup diagnostic line logged in hybrid mode when
// default-tenant translation is enabled, or "" otherwise (ADR-0096 R21).
func (s settings) tokenChoice() string {
	if s.managerURL == "" || s.m2mMode != hybridMode {
		return ""
	}
	if s.m2m.Origin == m2m.FromFile {
		return fmt.Sprintf("M2M_AUTH_MODE is hybrid and %s is present; sending that token to tenant-manager", s.m2m.TokenFile)
	}
	return fmt.Sprintf("M2M_AUTH_MODE is hybrid and %s is absent; sending a client-credentials token from %s to tenant-manager", s.m2m.TokenFile, s.m2m.TokenURL)
}

// readSettings returns the settings that env holds, given as os.Environ
// returns it, using [m2m.DefaultTokenFile] for projected service account tokens.
func readSettings(env []string) (settings, error) {
	return readSettingsWithTokenFile(env, m2m.DefaultTokenFile)
}

// readSettingsWithTokenFile parses and validates env, using tokenFile as the
// path checked for projected service account tokens when
// AUTHZ_TENANT_MANAGER_URL is non-empty. It returns an error that names every
// variable it refuses, with the values the variable accepts:
//
//   - a value of a variable of the table that the table does not accept;
//   - MICROSERVICE_NAME or MICROSERVICE_NAMESPACE unset or empty;
//   - when AUTHZ_TENANT_MANAGER_URL is non-empty, invalid ADR-0096 outgoing
//     token settings or unreadable selected token/credential files;
//   - a set variable whose name, in upper case, begins with
//     AUTHZ_POLICY_ADMIN_ and is not one of the table, whatever its value,
//     unless the name contains _SERVICE_ or _PORT_ or ends in _PORT, the forms
//     in which Kubernetes passes the address of a Service.
func readSettingsWithTokenFile(env []string, tokenFile string) (settings, error) {
	values := map[string]string{}
	var names []string
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		values[name] = value
		names = append(names, name)
	}
	slices.Sort(names)

	var refused []error
	s := settings{
		publicPort:        "18090",
		namespace:         values[envNamespace],
		defaultTenantName: cmp.Or(values[envDefaultTenant], tenant.DefaultName),
		tenantAdminRole:   access.DefaultTenantAdminRole,
	}
	if raw := values[envPort]; raw != "" {
		port, err := parsePort(raw)
		if err != nil {
			refused = append(refused, err)
		}
		s.publicPort = port
	}
	if raw := values[envTenantAdminRole]; strings.TrimSpace(raw) != "" {
		s.tenantAdminRole = raw
	}
	s.policyManagerRoles = access.ParsePolicyManagerRoles(values[envPolicyManagerRoles])

	rawManagerURL := values[envManagerURL]
	managerEnabled := strings.TrimSpace(rawManagerURL) != ""
	if managerEnabled {
		if problem := urlProblem(rawManagerURL); problem != "" {
			refused = append(refused, fmt.Errorf("%s %s", envManagerURL, problem))
		} else {
			s.managerURL = rawManagerURL
		}
	}

	// Validate AUTHZ_DEFAULT_TENANT under the rules matching whether
	// tenant-manager translation is enabled. When AUTHZ_TENANT_MANAGER_URL is
	// set but invalid, pass a valid placeholder URL so AUTHZ_DEFAULT_TENANT
	// still checks the tenant-manager identifier form in the same startup pass.
	checkManagerURL := s.managerURL
	if managerEnabled && checkManagerURL == "" {
		checkManagerURL = "https://tenant-manager.invalid"
	}
	if _, err := tenant.NewDefault(tenant.Config{Name: values[envDefaultTenant], ManagerURL: checkManagerURL}); err != nil {
		refused = append(refused, fmt.Errorf("%s: %w", envDefaultTenant, err))
	}

	if managerEnabled {
		s.readOutgoingM2M(values, tokenFile, &refused)
	}

	if level := values[envLogLevel]; level != "" && !slices.Contains(logLevels, strings.ToLower(level)) {
		refused = append(refused, fmt.Errorf("%s accepts %s in any case", envLogLevel, strings.Join(logLevels, ", ")))
	}
	for _, name := range []string{envServiceName, envNamespace} {
		if values[name] == "" {
			refused = append(refused, fmt.Errorf("%s is not set; the DBaaS client puts it in the classifier "+
				"of the database it looks for", name))
		}
	}
	for _, name := range names {
		upper := strings.ToUpper(name)
		if !strings.HasPrefix(upper, settingsPrefix) || name == envPort || serviceVariable(upper) {
			continue
		}
		refused = append(refused, fmt.Errorf("%s is not a variable of authz-policy-admin, which reads %s",
			name, envPort))
	}
	return s, errors.Join(refused...)
}

// readOutgoingM2M parses and validates the ADR-0096 outgoing M2M token
// settings when AUTHZ_TENANT_MANAGER_URL is non-empty (ADR-0111 R5).
func (s *settings) readOutgoingM2M(values map[string]string, tokenFile string, refused *[]error) {
	renewBefore := m2m.DefaultRenewBefore
	if raw := values[envClientRenewBefore]; raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 || n > maxSeconds {
			*refused = append(*refused, fmt.Errorf("%s=%q: expected an integer number of seconds from 0 to %d",
				envClientRenewBefore, raw, maxSeconds))
		} else {
			renewBefore = time.Duration(n) * time.Second
		}
	}

	tokenURL := ""
	if raw := values[envClientTokenURL]; raw != "" {
		if problem := urlProblem(raw); problem != "" {
			*refused = append(*refused, fmt.Errorf("%s %s", envClientTokenURL, problem))
		} else {
			tokenURL = raw
		}
	}

	s.m2m = m2m.Config{
		TokenURL:         tokenURL,
		ClientIDFile:     cmp.Or(values[envClientIDFile], m2m.DefaultClientIDFile),
		ClientSecretFile: cmp.Or(values[envClientSecretFile], m2m.DefaultClientSecretFile),
		RenewBefore:      renewBefore,
		TokenFile:        tokenFile,
		WatchInterval:    m2m.DefaultWatchInterval,
	}

	mode, ok := parseAuthMode(values[envM2MAuthMode])
	if !ok {
		*refused = append(*refused, fmt.Errorf("%s=%q: expected one of %s (case-insensitive)",
			envM2MAuthMode, values[envM2MAuthMode], strings.Join(authModes, ", ")))
		return
	}
	s.m2mMode = mode

	switch mode {
	case k8sMode:
		s.m2m.Origin = m2m.FromFile
		s.m2m.StartToken = requireTokenFile(refused, "M2M_AUTH_MODE=k8s: authz-policy-admin sends the token in", s.m2m.TokenFile)
	case hybridMode:
		present, err := m2m.Present(s.m2m.TokenFile)
		switch {
		case err != nil:
			*refused = append(*refused, fmt.Errorf(
				"M2M_AUTH_MODE=hybrid: whether a file is present at %s decides which token authz-policy-admin sends, and the path cannot be resolved: %w",
				s.m2m.TokenFile, err))
		case present:
			s.m2m.Origin = m2m.FromFile
			s.m2m.StartToken = requireTokenFile(refused, "M2M_AUTH_MODE=hybrid with its token file present: authz-policy-admin sends the token in", s.m2m.TokenFile)
		default:
			s.m2m.Origin = m2m.FromClientCredentials
			checkClientCredentials(values, &s.m2m, refused, "M2M_AUTH_MODE is hybrid and no file is present at "+s.m2m.TokenFile, "")
		}
	default:
		s.m2m.Origin = m2m.FromClientCredentials
		condition := "M2M_AUTH_MODE is legacy"
		if values[envM2MAuthMode] == "" {
			condition = "M2M_AUTH_MODE is legacy, its default"
		}
		checkClientCredentials(values, &s.m2m, refused, condition, ", or set M2M_AUTH_MODE=k8s to send the token in "+s.m2m.TokenFile)
	}
}

func parseAuthMode(raw string) (string, bool) {
	if raw == "" {
		return legacyMode, true
	}
	for _, m := range authModes {
		if strings.EqualFold(raw, m) {
			return m, true
		}
	}
	return "", false
}

func checkClientCredentials(values map[string]string, cfg *m2m.Config, refused *[]error, condition, other string) {
	// Check the raw env value so a malformed token URL already reported above
	// is not also reported as missing.
	if values[envClientTokenURL] == "" {
		*refused = append(*refused, fmt.Errorf(
			"%s is unset or empty, and authz-policy-admin obtains its token there while %s: expected the http or https URL of the token endpoint%s",
			envClientTokenURL, condition, other))
	}
	requireTokenFile(refused, envClientIDFile+": while "+condition+", authz-policy-admin reads its client id from", cfg.ClientIDFile)
	requireTokenFile(refused, envClientSecretFile+": while "+condition+", authz-policy-admin reads its client secret from", cfg.ClientSecretFile)
}

func requireTokenFile(refused *[]error, use, path string) string {
	content, err := m2m.ReadFile(path)
	if err != nil {
		*refused = append(*refused, fmt.Errorf("%s %s, and that file cannot be used: %w", use, path, err))
	}
	return content
}

// urlProblem names the first HTTP(S) URL rule that raw breaks, or returns ""
// when valid. It never quotes raw when raw contains '@' so userinfo passwords
// cannot leak into startup errors.
func urlProblem(raw string) string {
	if strings.Contains(raw, "?") {
		return "has a query"
	}
	if strings.Contains(raw, "#") {
		return "has a fragment"
	}
	secret := strings.Contains(raw, "@")
	if i := strings.IndexFunc(raw, func(r rune) bool { return !urlRune(r) }); i >= 0 {
		position := utf8.RuneCountInString(raw[:i]) + 1
		if secret {
			return fmt.Sprintf("has a character that RFC 3986 does not allow at position %d", position)
		}
		r, _ := utf8.DecodeRuneInString(raw[i:])
		return fmt.Sprintf("has %q at position %d, which RFC 3986 does not allow", string(r), position)
	}
	u, err := url.Parse(raw)
	var parseError *url.Error
	switch {
	case !secret && errors.As(err, &parseError):
		return fmt.Sprintf("does not parse as a URL (%v)", parseError.Err)
	case err != nil:
		return "does not parse as a URL"
	case u.Scheme != "http" && u.Scheme != "https":
		return "has no http or https scheme"
	case u.Hostname() == "":
		return "has no host"
	case u.User != nil:
		return "has a user"
	case strings.HasSuffix(u.Host, ":"):
		return "has an empty port"
	case !urlPort(u.Port()):
		return "has a port outside 1 to 65535 without leading zeros"
	}
	return ""
}

// urlRune reports whether RFC 3986 allows r in a URI, excluding '?' and '#'.
func urlRune(r rune) bool {
	return strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/[]@!$&'()*+,;=%", r)
}

// urlPort reports whether port is empty or a base-10 integer from 1 to 65535
// without leading zeros.
func urlPort(port string) bool {
	if port == "" {
		return true
	}
	if port[0] == '0' {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

// parsePort returns raw, a port number in decimal digits with an optional
// sign, as decimal digits alone. It refuses the number of the internal port,
// which the public port cannot share.
func parsePort(raw string) (string, error) {
	if strings.Contains(raw, "://") {
		// The kubelet sets <SERVICE>_PORT to tcp://<address>:<port> in every
		// container of the namespace, and the Service of this chart is named
		// authz-policy-admin.
		return "", fmt.Errorf("%s holds an address where a port number from 1 to 65535 is expected; Kubernetes "+
			"passes the address of the Service authz-policy-admin under this name unless the Pod sets "+
			"enableServiceLinks: false", envPort)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) == internalPort {
		return "", fmt.Errorf("%s accepts a port number from 1 to 65535 other than %s, which the internal port takes",
			envPort, internalPort)
	}
	return strconv.Itoa(n), nil
}

// serviceVariable reports whether name, in upper case, has a form in which
// Kubernetes passes the address of a Service: it contains _SERVICE_ or _PORT_,
// or ends in _PORT.
func serviceVariable(name string) bool {
	return strings.Contains(name, "_SERVICE_") || strings.Contains(name, "_PORT_") || strings.HasSuffix(name, "_PORT")
}
