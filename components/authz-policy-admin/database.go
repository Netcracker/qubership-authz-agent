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
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/knadh/koanf/v2"
	dbaasbase "github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3"
	basemodel "github.com/netcracker/qubership-core-lib-go-dbaas-base-client/v3/model"
	pgdbaas "github.com/netcracker/qubership-core-lib-go-dbaas-postgres-client/v4"
	"github.com/netcracker/qubership-core-lib-go-dbaas-postgres-client/v4/model"
	"github.com/netcracker/qubership-core-lib-go/v3/security"
	"github.com/netcracker/qubership-core-lib-go/v3/serviceloader"
	"github.com/uptrace/bun"

	"authz-agent/components/authz-policy-admin/internal/pgstart"
	"authz-agent/components/authz-policy-admin/internal/schema"
	"authz-agent/components/authz-policy-admin/internal/server"
)

// migrationLockKey is the key of the PostgreSQL advisory lock under which
// replicas apply the schema migrations one at a time: the bytes of
// "authzpa" read as a number.
const migrationLockKey int64 = 0x617574687a7061

// The bounds of the start (ADR-0109 R10, R14). connectTimeout bounds each
// connection check, encoding check, advisory-lock try, advisory-unlock try,
// transaction rollback, and session cleanup wait. Unreachable or lost-session
// attempts repeat after a pause that doubles from retryFirst up to retryMax,
// logging a warning at most once in warnEvery. A replica tries the advisory
// lock once in lockPoll; migrationTimeout bounds the combined wait for that
// lock and applying the schema migrations, and tableLockTimeout bounds each
// wait of a schema migration statement for a PostgreSQL table lock.
const (
	connectTimeout   = 10 * time.Second
	retryFirst       = time.Second
	retryMax         = 30 * time.Second
	warnEvery        = 30 * time.Second
	migrationTimeout = 120 * time.Second
	tableLockTimeout = 10 * time.Second
	lockPoll         = time.Second
)

// database is how the command reaches its PostgreSQL database.
type database struct {
	// store returns the pool of the store. The store calls it for each
	// request, which lets the DBaaS client replace a pool whose password
	// changed.
	store server.Open
	// poll returns a dedicated pool for GET /access/v3/config/polling so
	// polling isolates its DBaaS cache lock and connections from store traffic.
	poll server.Open
	// migrate reaches the database, repeating while it is unreachable or while
	// a startup session is lost, and applies the schema migrations.
	migrate func(context.Context) error
}

// newDbaaSPool registers the token provider of the DBaaS client and returns a
// DBaaS pool that finds databases through providers, then through the secrets
// mounted under /etc/secrets/dbaas-secrets, and then through DBaaS.
func newDbaaSPool(providers ...basemodel.LogicalDbProvider) *dbaasbase.DbaaSPool {
	serviceloader.Register(1, &noM2MToken{})
	return dbaasbase.NewDbaaSPool(basemodel.PoolOptions{LogicalDbProviders: providers})
}

// dbaasDatabase returns the service database of authz-policy-admin that the
// DBaaS client finds through pool. The store, polling, and the migrator each
// get a client of their own, so each has its own pool: the migrator narrows
// its pool to one connection and fences it, and the store and polling pools
// keep the settings of the client without sharing lock or connection
// contention.
func dbaasDatabase(pool *dbaasbase.DbaaSPool) (database, error) {
	storeClient, err := pgdbaas.NewClient(pool).ServiceDatabase().GetPgClient()
	if err != nil {
		return database{}, fmt.Errorf("the DBaaS client of the store: %w", err)
	}
	pollClient, err := pgdbaas.NewClient(pool).ServiceDatabase().GetPgClient()
	if err != nil {
		return database{}, fmt.Errorf("the DBaaS client of polling: %w", err)
	}
	fence := &pgstart.Fence{}
	migratorClient, err := pgdbaas.NewClient(pool).ServiceDatabase().GetPgClient(
		&model.PgOptions{SqlOptions: []stdlib.OptionOpenDB{fence.Option()}})
	if err != nil {
		return database{}, fmt.Errorf("the DBaaS client of the migrator: %w", err)
	}
	classifier := pgdbaas.ServiceClassifier(context.Background())
	migrate := func(ctx context.Context) error {
		logger.Infof("looking for the database of the classifier %v", classifier)
		return pgstart.Start(ctx, pgstart.Config{
			Open:             acquire(migratorClient),
			Fence:            fence,
			LockKey:          migrationLockKey,
			MigrationTimeout: migrationTimeout,
			TableLockTimeout: tableLockTimeout,
			LockPoll:         lockPoll,
			CheckTimeout:     connectTimeout,
			Migrations:       schema.Migrations(),
		}, pgstart.Retry{
			First:     retryFirst,
			Max:       retryMax,
			WarnEvery: warnEvery,
			Warn: func(err error, attempts int, pause time.Duration) {
				if errors.Is(err, pgstart.ErrSessionLost) {
					logger.Warnf("the database of the classifier %v lost its startup session after %d attempts, the next one in %s: %v",
						classifier, attempts, pause, err)
					return
				}
				logger.Warnf("the database of the classifier %v is unreachable after %d attempts, the next one in %s: %v",
					classifier, attempts, pause, err)
			},
		})
	}
	return database{store: acquire(storeClient), poll: acquire(pollClient), migrate: migrate}, nil
}

// acquire returns the function that gets the pool of client. Its error
// carries the cause of a DBaaS client error, and a panic of the client, such
// as on connection properties that lack a value it needs, returns as an
// error: the start then repeats its attempt, a northbound request answers 500,
// and a v3 distribution request answers 503.
func acquire(client pgdbaas.PgClient) server.Open {
	return func(ctx context.Context) (db *bun.DB, err error) {
		defer func() {
			if r := recover(); r != nil {
				db, err = nil, fmt.Errorf("the DBaaS client failed while getting the connection to the database: %v", r)
			}
		}()
		db, err = client.GetBunDb(ctx)
		return db, withCause(err)
	}
}

// openDatabase returns the database of the command through a new DBaaS pool.
// The DBaaS client panics where it refuses its settings, such as an
// M2M_AUTH_MODE it does not know; openDatabase returns that as an error, so the
// start stops with one line.
func openDatabase() (db database, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the DBaaS client refused to start: %v", r)
		}
	}()
	return dbaasDatabase(newDbaaSPool())
}

// dbaasProperties is the property source of the settings of the DBaaS client
// that authz-policy-admin sets itself. The client sends one request to DBaaS
// for each attempt of the start rather than repeating it twelve times five
// seconds apart: the start repeats its attempts itself, and an attempt that
// waited for the client's repeats would end at connectTimeout with the
// client's "Request canceled." in place of the reason the request failed.
// When API_DBAAS_ADDRESS is unset or blank, dbaasProperties supplies a
// non-routable loopback placeholder for api.dbaas.address so NewDbaasClient
// does not panic under M2M_AUTH_MODE=k8s (authz-policy-admin reaches its
// database through /etc/secrets/dbaas-secrets rather than calling DBaaS).
type dbaasProperties struct{}

func (dbaasProperties) Read(k *koanf.Koanf) (map[string]any, error) {
	// Return flat dotted keys matching EnvPropertySource's flattened map so
	// overriding an empty API_DBAAS_ADDRESS="" replaces the same top-level
	// koanf entry deterministically rather than racing a nested "api" map.
	props := map[string]any{
		"dbaas.baseclient.retry.max-attempts": 0,
	}
	if k == nil || strings.TrimSpace(k.String("api.dbaas.address")) == "" {
		props["api.dbaas.address"] = "http://127.0.0.1:1"
	}
	return props, nil
}

func (dbaasProperties) ReadBytes(*koanf.Koanf) ([]byte, error) {
	return nil, errors.New("dbaasProperties is read as a map")
}

// withCause returns err with the cause of the DBaaS client error it wraps
// added to its text. The text of a [basemodel.DbaaSCreateDbError] names only
// the response code and the client's message, such as "Failed to connect to
// dbaas.", and leaves out why the request failed.
func withCause(err error) error {
	var dbaasErr basemodel.DbaaSCreateDbError
	if errors.As(err, &dbaasErr) && dbaasErr.Errors != nil {
		return fmt.Errorf("%w: %v", err, dbaasErr.Errors)
	}
	return err
}

// errNoM2MToken is the error of every call of [noM2MToken].
var errNoM2MToken = errors.New("authz-policy-admin has no M2M token for DBaaS, so it reaches its database only " +
	"through a secret mounted under /etc/secrets/dbaas-secrets whose classifier matches")

// noM2MToken is the token provider the DBaaS client requires before it is
// created. authz-policy-admin gives the DBaaS client no M2M token (outbound
// M2M tokens are wired only to the tenant-manager transport when
// AUTHZ_TENANT_MANAGER_URL is set), so every call returns errNoM2MToken. Under
// M2M_AUTH_MODE legacy, the default, a request of the DBaaS client fails before
// it is sent.
type noM2MToken struct{}

var _ security.TokenProvider = (*noM2MToken)(nil)

func (*noM2MToken) GetToken(context.Context) (string, error) { return "", errNoM2MToken }

func (*noM2MToken) ValidateToken(context.Context, string) (*jwt.Token, error) {
	return nil, errNoM2MToken
}

func (*noM2MToken) GetClaimValue(*jwt.Token, string) (any, error) { return nil, errNoM2MToken }

func (*noM2MToken) GetTokenAttribute(context.Context, string) (string, error) {
	return "", errNoM2MToken
}
