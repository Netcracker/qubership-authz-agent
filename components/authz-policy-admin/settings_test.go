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
	"strings"
	"testing"
)

func TestReadSettings_Accepts(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want settings
	}{
		{"nothing set", []string{"PATH=/bin"}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"empty values", []string{"AUTHZ_POLICY_ADMIN_PORT=", "LOG_LEVEL="}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"a port", []string{"AUTHZ_POLICY_ADMIN_PORT=19000"}, settings{publicPort: "19000", defaultTenant: "default"}},
		{"the lowest port", []string{"AUTHZ_POLICY_ADMIN_PORT=1"}, settings{publicPort: "1", defaultTenant: "default"}},
		{"the highest port", []string{"AUTHZ_POLICY_ADMIN_PORT=65535"}, settings{publicPort: "65535", defaultTenant: "default"}},
		{"the port below the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8180"}, settings{publicPort: "8180", defaultTenant: "default"}},
		{"the port above the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8182"}, settings{publicPort: "8182", defaultTenant: "default"}},
		{"a port with a plus sign and leading zeros", []string{"AUTHZ_POLICY_ADMIN_PORT=+019000"}, settings{publicPort: "19000", defaultTenant: "default"}},
		{"a log level in upper case", []string{"LOG_LEVEL=FATAL"}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"the variables of the Service authz-policy-admin", []string{
			"AUTHZ_POLICY_ADMIN_SERVICE_HOST=10.0.0.1",
			"AUTHZ_POLICY_ADMIN_SERVICE_PORT_WEB=18090",
			"AUTHZ_POLICY_ADMIN_PORT_18090_TCP=tcp://10.0.0.1:18090",
			"AUTHZ_POLICY_ADMIN_PORT_18090_TCP_PROTO=tcp",
		}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"the address variable of a Service named authz-policy-admin-db", []string{"AUTHZ_POLICY_ADMIN_DB_PORT=tcp://10.0.0.2:5432"},
			settings{publicPort: "18090", defaultTenant: "default"}},
		{"a variable of the agent", []string{"AUTHZ_PUBLIC_ADDR=0.0.0.0:8080"}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"an empty default tenant", []string{"AUTHZ_DEFAULT_TENANT="}, settings{publicPort: "18090", defaultTenant: "default"}},
		{"a default tenant", []string{"AUTHZ_DEFAULT_TENANT=acme"}, settings{publicPort: "18090", defaultTenant: "acme"}},
		{"a default tenant outside ASCII", []string{"AUTHZ_DEFAULT_TENANT=\u0442\u0435\u043d\u0430\u043d\u0442"}, settings{publicPort: "18090", defaultTenant: "\u0442\u0435\u043d\u0430\u043d\u0442"}},
		{"a default tenant of 128 bytes", []string{"AUTHZ_DEFAULT_TENANT=" + strings.Repeat("a", 128)},
			settings{publicPort: "18090", defaultTenant: strings.Repeat("a", 128)}},
		{"a default tenant with a space at each end", []string{"AUTHZ_DEFAULT_TENANT= acme "},
			settings{publicPort: "18090", defaultTenant: " acme "}},
		{"a blank tenant-manager URL", []string{"AUTHZ_TENANT_MANAGER_URL=  "}, settings{publicPort: "18090", defaultTenant: "default"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readSettings(append(tt.env, identity...))
			if err != nil {
				t.Fatalf("readSettings(%q) = %v", tt.env, err)
			}
			if got != tt.want {
				t.Errorf("readSettings(%q) = %+v, want %+v", tt.env, got, tt.want)
			}
		})
	}
}

// A refusal names the variable. It leaves out the value of a name the command
// does not read, since a misplaced secret lands in an unknown name as easily
// as in a known one.
func TestReadSettings_Refuses(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"a port that is not a number", []string{"AUTHZ_POLICY_ADMIN_PORT=web"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"port zero", []string{"AUTHZ_POLICY_ADMIN_PORT=0"}, []string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"a port above 65535", []string{"AUTHZ_POLICY_ADMIN_PORT=65536"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"the internal port", []string{"AUTHZ_POLICY_ADMIN_PORT=8181"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181"}},
		{"the internal port with a sign and a leading zero", []string{"AUTHZ_POLICY_ADMIN_PORT=+08181"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535 other than 8181"}},
		{"a port with a space", []string{"AUTHZ_POLICY_ADMIN_PORT= 19000"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts a port number from 1 to 65535"}},
		{"the address Kubernetes passes for the Service authz-policy-admin", []string{"AUTHZ_POLICY_ADMIN_PORT=tcp://10.0.0.1:18090"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT holds an address", "enableServiceLinks: false"}},
		{"an unknown log level", []string{"LOG_LEVEL=verbose"}, []string{"LOG_LEVEL accepts debug, info, warn, error, fatal"}},
		{"a misspelled name", []string{"AUTHZ_POLICY_ADMIN_DATADIR=s3cr3t"},
			[]string{"AUTHZ_POLICY_ADMIN_DATADIR is not a variable of authz-policy-admin"}},
		{"an unknown name in lower case", []string{"authz_policy_admin_data_dir=s3cr3t"},
			[]string{"authz_policy_admin_data_dir is not a variable of authz-policy-admin"}},
		{"an unknown name with an empty value", []string{"AUTHZ_POLICY_ADMIN_TIMEOUT="},
			[]string{"AUTHZ_POLICY_ADMIN_TIMEOUT is not a variable of authz-policy-admin"}},
		{"an unknown name beside a name of the table", []string{"AUTHZ_POLICY_ADMIN_PORT=19000", "AUTHZ_POLICY_ADMIN_TIMEOUT=5"},
			[]string{"AUTHZ_POLICY_ADMIN_TIMEOUT is not a variable of authz-policy-admin"}},
		{"two variables", []string{"AUTHZ_POLICY_ADMIN_PORT=web", "AUTHZ_POLICY_ADMIN_DATADIR=/data"},
			[]string{"AUTHZ_POLICY_ADMIN_PORT accepts", "AUTHZ_POLICY_ADMIN_DATADIR is not a variable"}},
		{"the data directory of the file store", []string{"AUTHZ_POLICY_ADMIN_DATA_DIR=/data"},
			[]string{"AUTHZ_POLICY_ADMIN_DATA_DIR is not a variable of authz-policy-admin"}},
		{"a default tenant of 129 bytes", []string{"AUTHZ_DEFAULT_TENANT=" + strings.Repeat("a", 129)},
			[]string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 bytes of UTF-8 text without control characters"}},
		{"a default tenant with a line break", []string{"AUTHZ_DEFAULT_TENANT=ac\nme"},
			[]string{"AUTHZ_DEFAULT_TENANT: default tenant", "1 to 128 bytes of UTF-8 text without control characters"}},
		{"a tenant-manager URL", []string{"AUTHZ_TENANT_MANAGER_URL=http://admin:s3cr3t@tenant-manager:8080"},
			[]string{"AUTHZ_TENANT_MANAGER_URL is set, and authz-policy-admin does not translate the default tenant " +
				"through tenant-manager yet; leave it empty, and set AUTHZ_DEFAULT_TENANT"}},
		{"a default tenant, a tenant-manager URL, and a port", []string{
			"AUTHZ_DEFAULT_TENANT=ac\nme", "AUTHZ_TENANT_MANAGER_URL=http://tenant-manager:8080", "AUTHZ_POLICY_ADMIN_PORT=web",
		}, []string{"AUTHZ_DEFAULT_TENANT: default tenant", "AUTHZ_TENANT_MANAGER_URL is set", "AUTHZ_POLICY_ADMIN_PORT accepts"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readSettings(append(tt.env, identity...))
			if err == nil {
				t.Fatalf("readSettings(%q) = nil, want an error with %q", tt.env, tt.want)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("readSettings(%q) = %q, want it to contain %q", tt.env, err, want)
				}
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("readSettings(%q) = %q, which carries the value of the variable", tt.env, err)
			}
		})
	}
}

// The DBaaS client needs the name and the namespace of the service, and
// panics without them, so the start refuses an unset or empty one first.
func TestReadSettings_RefusesAMissingIdentity(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"neither", nil, []string{"MICROSERVICE_NAME is not set", "MICROSERVICE_NAMESPACE is not set"}},
		{"no name", []string{"MICROSERVICE_NAMESPACE=authz-test"}, []string{"MICROSERVICE_NAME is not set"}},
		{"an empty namespace", []string{"MICROSERVICE_NAME=authz-policy-admin", "MICROSERVICE_NAMESPACE="},
			[]string{"MICROSERVICE_NAMESPACE is not set"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readSettings(tt.env)
			if err == nil {
				t.Fatalf("readSettings(%q) = nil, want an error with %q", tt.env, tt.want)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("readSettings(%q) = %q, want it to contain %q", tt.env, err, want)
				}
			}
			if n := strings.Count(err.Error(), "is not set"); n != len(tt.want) {
				t.Errorf("readSettings(%q) = %q, which refuses %d variables as unset, want %d", tt.env, err, n, len(tt.want))
			}
		})
	}
}
