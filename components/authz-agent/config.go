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
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"authz-agent/components/authz-agent/internal/authn"
	"authz-agent/components/authz-agent/internal/m2m"
	"authz-agent/components/authz-agent/internal/pull"
	"authz-agent/components/authz-agent/internal/urltext"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/tenant"
)

// config is what the service needs to start. Every value that a setting
// controls comes from an environment variable that loadConfig reads by its
// exact name, such as AUTHZ_HTTP_ADDR for Addr. Pull.HTTPTimeout and
// M2M.WatchInterval are fixed, and M2M.TokenFile is the path that loadConfig
// takes.
type config struct {
	// Addr is the listen address of the internal surface: the probes, the
	// metrics, and /api-version.
	Addr string
	// PublicAddr is the listen address of the surface the clients call.
	PublicAddr string
	// Authn configures the trusted providers; an empty File disables them.
	Authn authn.Config
	// Pull configures the policy pull; [pull.Config] says what disables it.
	Pull pull.Config
	// M2M configures the token that the agent sends, which M2M.Origin
	// chooses: by Mode, and in hybrid by whether the token file is present
	// at the start.
	M2M m2m.Config
	// Mode is the value of M2M_AUTH_MODE, one of authModes.
	Mode string
	// DefaultTenant is the name of the tenant a check request is decided in
	// when it names none. The tenant-manager at Authn.TenantManagerURL
	// translates it to the tenant's ID; with an empty URL it is the ID.
	DefaultTenant string
	// PIPTimeout bounds one call of a PIP the generated policies make.
	PIPTimeout time.Duration
	// EntitlementsURL is the base URL of the entitlements service, which a
	// condition on subject.entitledResources calls for a user; empty fails
	// such a condition's operand.
	EntitlementsURL string
}

// The values of M2M_AUTH_MODE; ADR-0096 R2 gives the token that each one
// sends.
const (
	legacyMode = "legacy"
	hybridMode = "hybrid"
	k8sMode    = "k8s"
)

// authModes are the values of M2M_AUTH_MODE.
var authModes = []string{legacyMode, hybridMode, k8sMode}

// logLevels are the values of LOG_LEVEL, the level names the platform logger
// reads.
var logLevels = []string{"debug", "info", "warn", "error", "fatal"}

// maxSeconds is the largest whole number of seconds a [time.Duration] holds:
// 9223372036, about 292 years.
const maxSeconds = math.MaxInt64 / int64(time.Second)

// maxRetries is the largest number of attempts per request that
// AUTHZ_JWKS_HTTP_RETRIES accepts. The chart's values schema has the same
// maximum.
const maxRetries = 100

// urlForm states the form of every URL setting. loadConfig ends an error that
// refuses a URL with it, once.
const urlForm = "each URL setting expects an http or https URL with a host, a port from 1 to 65535 if it has one, " +
	"and no user, query, or fragment, in the characters RFC 3986 allows"

// loadConfig builds the configuration from environ, whose entries have the
// form NAME=value, as [os.Environ] returns them. tokenFile is the path of the
// agent's token file, [m2m.DefaultTokenFile] outside tests. It checks the
// value of each setting that it reads, LOG_LEVEL included, as ADR-0107 R2
// states, and refuses every other variable that ADR-0107 R6 refuses. Unless it
// refused M2M_AUTH_MODE, it also checks the inputs of the token that
// M2M_AUTH_MODE chooses, and refuses each one that the agent cannot use
// (ADR-0096 R20). The error names each refused variable. For a refused value
// it adds the values the variable accepts, and quotes the value, except a URL,
// which can hold a password: for a URL it names the rule the value breaks, and
// states the URL form once at the end.
func loadConfig(environ []string, tokenFile string) (config, error) {
	s := newSettings(environ)
	cfg := s.config(tokenFile)
	s.refuseOthers(environ)
	if len(s.refused) == 0 {
		return cfg, nil
	}
	if s.urlRefused {
		s.refused = append(s.refused, urlForm)
	}
	return config{}, errors.New(strings.Join(s.refused, "; "))
}

// settings reads the variables of environ by their exact names. It records
// each name it reads, and each refusal as one part of the error that
// [loadConfig] returns. A method that checks a value returns its fallback
// where the value is empty or refused, except httpURL, which returns "".
// [settings.name] refuses an empty value too.
type settings struct {
	values     map[string]string
	read       map[string]bool
	refused    []string
	urlRefused bool
}

// newSettings indexes environ by name. Where a name occurs twice, the first
// entry wins, as it does for [os.Getenv].
func newSettings(environ []string) *settings {
	s := &settings{values: map[string]string{}, read: map[string]bool{}}
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		if _, seen := s.values[name]; !seen {
			s.values[name] = value
		}
	}
	return s
}

// config reads every setting of the agent. It reads each one whatever the
// values of the others, so that s.read holds every setting's name afterwards.
// The settings of the client credentials token are read and checked in every
// mode, even where the token that M2M_AUTH_MODE chooses leaves them unused
// (ADR-0096 R20).
func (s *settings) config(tokenFile string) config {
	cfg := config{
		Addr:       s.address("AUTHZ_HTTP_ADDR", "0.0.0.0:8181"),
		PublicAddr: s.address("AUTHZ_PUBLIC_ADDR", "0.0.0.0:8080"),
		Authn: authn.Config{
			File:             s.get("AUTHZ_TRUSTED_PROVIDERS_FILE", authn.DefaultFile),
			Required:         s.boolean("AUTHZ_JWKS_BOOTSTRAP_REQUIRED", true),
			HTTPTimeout:      s.seconds("AUTHZ_JWKS_HTTP_TIMEOUT", 1, authn.DefaultHTTPTimeout),
			HTTPRetries:      s.integer("AUTHZ_JWKS_HTTP_RETRIES", 1, maxRetries, authn.DefaultHTTPRetries),
			TenantManagerURL: s.httpURL("AUTHZ_TENANT_MANAGER_URL"),
			ReloadInterval:   s.seconds("AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL", 0, authn.DefaultReloadInterval),
		},
		Pull: pull.Config{
			SourceURL:   strings.TrimRight(s.httpURL("AUTHZ_PAP_CLIENT_SOURCE_URL"), "/"),
			Interval:    s.seconds("AUTHZ_PAP_CLIENT_PULL_INTERVAL", 0, pull.DefaultInterval),
			HTTPTimeout: pull.DefaultHTTPTimeout,
		},
		M2M: m2m.Config{
			TokenURL:         s.httpURL("AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL"),
			ClientIDFile:     cmp.Or(s.get("AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE", ""), m2m.DefaultClientIDFile),
			ClientSecretFile: cmp.Or(s.get("AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE", ""), m2m.DefaultClientSecretFile),
			RenewBefore:      s.seconds("AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS", 0, m2m.DefaultRenewBefore),
			TokenFile:        tokenFile,
			WatchInterval:    m2m.DefaultWatchInterval,
		},
		DefaultTenant:   s.name("AUTHZ_DEFAULT_TENANT", tenant.DefaultName, "a tenant display name"),
		PIPTimeout:      s.seconds("AUTHZ_PIP_TIMEOUT", 1, regobuiltins.DefaultTimeout),
		EntitlementsURL: s.httpURL("AUTHZ_ENTITLEMENTS_URL"),
	}
	// A refused M2M_AUTH_MODE chooses no token, so no input of a token is
	// checked beyond the form of its setting.
	refusedBefore := len(s.refused)
	cfg.Mode = s.fromList("M2M_AUTH_MODE", authModes, legacyMode)
	if len(s.refused) == refusedBefore {
		s.outgoingToken(&cfg.M2M, cfg.Mode)
	}
	// The platform logger applies LOG_LEVEL itself, and runs at info where the
	// value is not a level name; fromList refuses such a value instead. Of the
	// names that the platform logger reads, the check reads only LOG_LEVEL
	// (ADR-0107 R5).
	s.fromList("LOG_LEVEL", logLevels, "")
	return cfg
}

// get returns the value of the variable name, the empty string included, or
// fallback where name is unset. The caller decides what an empty value means:
// an empty AUTHZ_TRUSTED_PROVIDERS_FILE runs the service without trusted
// providers.
func (s *settings) get(name, fallback string) string {
	s.read[name] = true
	if value, ok := s.values[name]; ok {
		return value
	}
	return fallback
}

// name reads a name without the white space around it, and refuses one that is
// empty or only white space. what says what the variable names.
func (s *settings) name(name, fallback, what string) string {
	raw := s.get(name, fallback)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		s.refuse(name, raw, what+", not empty")
		return fallback
	}
	return trimmed
}

// seconds reads a whole number of seconds from minimum to [maxSeconds].
func (s *settings) seconds(name string, minimum int64, fallback time.Duration) time.Duration {
	raw := s.get(name, "")
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < minimum || n > maxSeconds {
		s.refuse(name, raw, fmt.Sprintf("an integer number of seconds from %d to %d", minimum, maxSeconds))
		return fallback
	}
	return time.Duration(n) * time.Second
}

// integer reads an integer from minimum to maximum.
func (s *settings) integer(name string, minimum, maximum, fallback int) int {
	raw := s.get(name, "")
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < minimum || n > maximum {
		s.refuse(name, raw, fmt.Sprintf("an integer from %d to %d", minimum, maximum))
		return fallback
	}
	return n
}

// boolean reads true or false without regard to case.
func (s *settings) boolean(name string, fallback bool) bool {
	raw := s.get(name, "")
	switch {
	case raw == "":
		return fallback
	case strings.EqualFold(raw, "true"):
		return true
	case strings.EqualFold(raw, "false"):
		return false
	}
	s.refuse(name, raw, "true or false")
	return fallback
}

// fromList reads one of values, compared without regard to case, and
// returns it as values spells it.
func (s *settings) fromList(name string, values []string, fallback string) string {
	raw := s.get(name, "")
	if raw == "" {
		return fallback
	}
	for _, v := range values {
		if strings.EqualFold(raw, v) {
			return v
		}
	}
	s.refuse(name, raw, "one of "+strings.Join(values, ", "))
	return fallback
}

// address reads a listen address <host>:<port>, whose host is empty, an IP
// address, or a host name, and whose port is from 0 to 65535.
func (s *settings) address(name, fallback string) string {
	raw := s.get(name, "")
	if raw == "" {
		return fallback
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || !listenHost(host) || !listenPort(port) {
		s.refuse(name, raw, "<host>:<port>, where the host is empty, an IP address, or a host name, and the port is from 0 to 65535, such as "+fallback)
		return fallback
	}
	return raw
}

// listenHost reports whether host is empty, an IP address, or a host name.
// A host name, as this check reads one, is labels of letters, digits, and
// hyphens joined by dots, and may end in one more dot. No label is empty or
// starts or ends with a hyphen, and the last label is not all digits, so
// 999.1.1.1 is neither an IP address nor a host name.
func listenHost(host string) bool {
	if host == "" {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// hostLabel matches one label of a host name.
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

// listenPort reports whether port is a decimal number from 0 to 65535,
// without a sign.
func listenPort(port string) bool {
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

// httpURL reads an http or https URL in the form [urlForm] states, and
// returns it as given. The scheme is read without regard to case. httpURL
// returns "" for an empty or refused value.
func (s *settings) httpURL(name string) string {
	raw := s.get(name, "")
	if raw == "" {
		return ""
	}
	if problem := urlProblem(raw); problem != "" {
		s.refused = append(s.refused, name+" "+problem)
		s.urlRefused = true
		return ""
	}
	return raw
}

// urlProblem names the first rule of [urlForm] that raw breaks, or else why
// [regobuiltins.CheckURL] refuses a call of raw, and returns "" for a URL
// that passes both. The result quotes no part of a value that
// holds an @, since the part before the @ can be a password. For a character
// outside RFC 3986 it gives the 1-based position, and the character itself
// where raw holds no @; for a value that does not parse, it adds the reason
// [url.Parse] gives where raw holds no @.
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
	case !urlPort(u.Port()):
		return "has a port outside 1 to 65535"
	}
	// The form above is that of a base url. A call of a url built on it also
	// has to pass the check of every call.
	if err := regobuiltins.CheckURL(raw); err != nil {
		return "is not a URL the agent calls: " + err.Error()
	}
	return ""
}

// urlRune reports whether RFC 3986 allows r in a URI, except ? and #, which
// start a query and a fragment.
func urlRune(r rune) bool {
	return strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/[]@!$&'()*+,;=%", r)
}

// urlPort reports whether port, as [url.URL.Port] returns it, is empty or a
// decimal number from 1 to 65535.
func urlPort(port string) bool {
	if port == "" {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

// outgoingToken sets cfg.Origin to the token that mode sends. It checks the
// inputs of that token and refuses each one that the agent cannot use
// (ADR-0096 R2, R20). Where the agent sends the token file, cfg.StartToken is
// set to the content read here. In hybrid, [m2m.Present] decides whether
// cfg.TokenFile is present at the start, and a path that it finds neither
// present nor absent is refused.
func (s *settings) outgoingToken(cfg *m2m.Config, mode string) {
	switch mode {
	case k8sMode:
		cfg.Origin = m2m.FromFile
		cfg.StartToken = s.requireFile("M2M_AUTH_MODE=k8s: the agent sends the token in", cfg.TokenFile)
	case hybridMode:
		present, err := m2m.Present(cfg.TokenFile)
		switch {
		case err != nil:
			s.refused = append(s.refused, fmt.Sprintf(
				"M2M_AUTH_MODE=hybrid: whether a file is present at %s decides which token the agent sends, and the path cannot be resolved: %v",
				cfg.TokenFile, err))
		case present:
			cfg.Origin = m2m.FromFile
			cfg.StartToken = s.requireFile("M2M_AUTH_MODE=hybrid with its token file present: the agent sends the token in", cfg.TokenFile)
		default:
			cfg.Origin = m2m.FromClientCredentials
			s.clientCredentials(cfg, "M2M_AUTH_MODE is hybrid and no file is present at "+cfg.TokenFile, "")
		}
	default:
		cfg.Origin = m2m.FromClientCredentials
		condition := "M2M_AUTH_MODE is legacy"
		if s.values["M2M_AUTH_MODE"] == "" {
			condition = "M2M_AUTH_MODE is legacy, its default"
		}
		s.clientCredentials(cfg, condition, ", or set M2M_AUTH_MODE=k8s to send the token in "+cfg.TokenFile)
	}
}

// clientCredentials refuses an unset or empty
// AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL, and each client credentials file of cfg
// that [m2m.ReadFile] refuses. condition says when the agent sends its client
// credentials token. other ends the refusal of the token endpoint with the way
// to send the other token, or is empty where the mode has none.
func (s *settings) clientCredentials(cfg *m2m.Config, condition, other string) {
	// The raw value is tested, so that a token endpoint of the wrong form,
	// refused where it was read, is not refused again as missing.
	if s.get("AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL", "") == "" {
		s.refused = append(s.refused, "AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL is unset or empty, and the agent obtains its token there while "+
			condition+": expected the http or https URL of the token endpoint, which the chart builds from IDENTITY_PROVIDER_URL, "+
			"and which a run without the chart sets whole"+other)
	}
	s.requireFile("AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE: while "+condition+", the agent reads its client id from", cfg.ClientIDFile)
	s.requireFile("AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE: while "+condition+", the agent reads its client secret from", cfg.ClientSecretFile)
}

// requireFile returns the content of the file at path as [m2m.ReadFile] reads
// it. Where ReadFile refuses the file, requireFile records a refusal made of
// use, path, and the reason, and returns "". use names the setting or the
// mode that makes the agent read the file.
func (s *settings) requireFile(use, path string) string {
	content, err := m2m.ReadFile(path)
	if err != nil {
		s.refused = append(s.refused, fmt.Sprintf("%s %s, and that file cannot be used: %v", use, path, err))
	}
	return content
}

// tokenChoice is the line that the agent logs at the start in hybrid, and ""
// in any other mode (ADR-0096 R21).
func (c config) tokenChoice() string {
	switch {
	case c.Mode != hybridMode:
		return ""
	case c.M2M.Origin == m2m.FromFile:
		return fmt.Sprintf("M2M_AUTH_MODE is hybrid and a file is present at %s, so the agent sends the token in that file", c.M2M.TokenFile)
	}
	return fmt.Sprintf("M2M_AUTH_MODE is hybrid and no file is present at %s, so the agent sends its client credentials token from %s",
		c.M2M.TokenFile, urltext.Text(c.M2M.TokenURL))
}

func (s *settings) refuse(name, raw, accepted string) {
	s.refused = append(s.refused, fmt.Sprintf("%s=%q: expected %s", name, raw, accepted))
}

// refuseOthers refuses, in the order of their names, the variables of environ
// that ADR-0107 R6 refuses: a name that begins with AUTHZ_ once folded to upper
// case, unless s read it by that exact name, or it is a service or a
// policy-admin variable. It names the variable and not its value. It runs
// after [settings.config], when s.read holds the name of every setting.
func (s *settings) refuseOthers(environ []string) {
	var names []string
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		folded := strings.ToUpper(name)
		if !strings.HasPrefix(folded, "AUTHZ_") || s.read[name] || serviceVariable(folded) ||
			strings.HasPrefix(folded, "AUTHZ_POLICY_ADMIN_") || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		expected := "a setting's name, or a name that contains _SERVICE_ or _PORT_, ends in _PORT, or begins with AUTHZ_POLICY_ADMIN_"
		if s.read[strings.ToUpper(name)] {
			expected = strings.ToUpper(name)
		}
		s.refused = append(s.refused, fmt.Sprintf("%s is set, but the agent has no setting of this name: expected %s", name, expected))
	}
}

// serviceVariable reports whether folded, a name already folded to upper
// case, is the name of a service variable: one that contains _SERVICE_ or
// _PORT_, or ends in _PORT, as Kubernetes names the variables of a Service.
func serviceVariable(folded string) bool {
	return strings.Contains(folded, "_SERVICE_") || strings.Contains(folded, "_PORT_") || strings.HasSuffix(folded, "_PORT")
}
