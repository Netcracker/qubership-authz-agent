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
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"authz-agent/internal/tenant"
)

const (
	envPort        = "AUTHZ_POLICY_ADMIN_PORT"
	envLogLevel    = "LOG_LEVEL"
	envServiceName = "MICROSERVICE_NAME"
	envNamespace   = "MICROSERVICE_NAMESPACE"
	// envDefaultTenant names the default tenant, the tenant of a request that
	// names none.
	envDefaultTenant = "AUTHZ_DEFAULT_TENANT"
	envManagerURL    = "AUTHZ_TENANT_MANAGER_URL"
)

// settingsPrefix begins the name of every variable of authz-policy-admin.
const settingsPrefix = "AUTHZ_POLICY_ADMIN_"

// logLevels are the values LOG_LEVEL accepts, in lower case.
var logLevels = []string{"debug", "info", "warn", "error", "fatal"}

// settings are the values of the variables in the table of the command's
// README.
type settings struct {
	// publicPort is the port of the public routes, in decimal digits.
	publicPort string
	// defaultTenant is the key of the policy data of the default tenant: the
	// value of AUTHZ_DEFAULT_TENANT as given, or tenant.DefaultName.
	defaultTenant string
}

// readSettings returns the settings that env holds, given as os.Environ
// returns it. It returns an error that names every variable it refuses, with
// the values the variable accepts:
//
//   - a value of a variable of the table that the table does not accept;
//   - MICROSERVICE_NAME or MICROSERVICE_NAMESPACE unset or empty;
//   - AUTHZ_TENANT_MANAGER_URL set to a value that is not blank, since the
//     command takes the default tenant as given and does not ask
//     tenant-manager for its key;
//   - a set variable whose name, in upper case, begins with
//     AUTHZ_POLICY_ADMIN_ and is not one of the table, whatever its value,
//     unless the name contains _SERVICE_ or _PORT_ or ends in _PORT, the forms
//     in which Kubernetes passes the address of a Service.
//
// A name is a variable of the table only as the table writes it. A variable
// of the table that is unset or empty takes the default of its row;
// MICROSERVICE_NAME and MICROSERVICE_NAMESPACE have no default.
func readSettings(env []string) (settings, error) {
	values := map[string]string{}
	var names []string
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		values[name] = value
		names = append(names, name)
	}
	slices.Sort(names)

	var refused []error
	s := settings{publicPort: "18090"}
	if raw := values[envPort]; raw != "" {
		port, err := parsePort(raw)
		if err != nil {
			refused = append(refused, err)
		}
		s.publicPort = port
	}
	if key, err := defaultTenant(values[envDefaultTenant]); err != nil {
		refused = append(refused, err)
	} else {
		s.defaultTenant = key
	}
	if strings.TrimSpace(values[envManagerURL]) != "" {
		refused = append(refused, fmt.Errorf("%s is set, and authz-policy-admin does not translate the default "+
			"tenant through tenant-manager yet; leave it empty, and set %s to the key of the policy data of the "+
			"default tenant", envManagerURL, envDefaultTenant))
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

// defaultTenant returns the key of the policy data of the default tenant for
// name, the value of AUTHZ_DEFAULT_TENANT: name itself, or tenant.DefaultName
// when name is empty. It returns an error that names AUTHZ_DEFAULT_TENANT when
// tenant.NewDefault refuses name.
func defaultTenant(name string) (string, error) {
	d, err := tenant.NewDefault(tenant.Config{Name: name})
	if err != nil {
		return "", fmt.Errorf("%s: %w", envDefaultTenant, err)
	}
	return d.ID(), nil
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
