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

package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"

	"github.com/uptrace/bun"
)

// domainPattern is what may appear as `{domainName}` in a request path. A
// name outside it is refused rather than changed into a name the caller did
// not send.
var domainPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validDomain(domain string) bool {
	return domainPattern.MatchString(domain) && domain != "." && domain != ".."
}

// The kinds of document in stub_domain_documents.
const (
	kindPolicies = "policies"
	kindPIPs     = "pips"
)

// Open returns the pool the store runs a query or a transaction on. The store
// calls it once for each request and does not close the pool.
type Open func(ctx context.Context) (*bun.DB, error)

// store keeps, in PostgreSQL, the body of the last PUT of policies and of
// PIPs for each domain, and a revision that every PUT increments. It keeps
// nothing in memory between requests, so stores of several replicas over one
// database answer the same.
//
// The v3 export serves the union of the domains, in the byte order of their
// names, and each hash is a content hash of that union: the same documents
// give the same hash on every replica and after every restart.
type store struct {
	open Open
	log  Logger

	// afterRevision, when set, runs in status between the read of the
	// revision and the read of the documents; tests use it.
	afterRevision func()
}

// document is one row of stub_domain_documents.
type document struct {
	kind, domain string
	body         []byte
}

// status is what GET /authz-policy-admin/hash reports.
type status struct {
	policiesHash, pipsHash string
	revision               int64
	domains                []string
}

// put stores raw as the body of the domain's document of kind and returns the
// content hash of the kind's union and the revision, both as the transaction
// that stored the body commits them. Every put increments the revision, a put
// of the body already stored too.
func put[T any](ctx context.Context, s *store, kind, domain string, raw []byte) (hash string, revision int64, err error) {
	db, err := s.open(ctx)
	if err != nil {
		return "", 0, err
	}
	// Under READ COMMITTED, whatever the database's default, the row lock of
	// stub_state orders the writes, so the documents read below hold every
	// write that committed before this one.
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(ctx context.Context, tx bun.Tx) error {
		if err := tx.Tx.QueryRowContext(ctx,
			`UPDATE stub_state SET revision = revision + 1 WHERE id = 1 RETURNING revision`).Scan(&revision); err != nil {
			return fmt.Errorf("incrementing the revision: %w", err)
		}
		if _, err := tx.Tx.ExecContext(ctx,
			`INSERT INTO stub_domain_documents (kind, domain, body) VALUES ($1, $2, $3)
			 ON CONFLICT (kind, domain) DO UPDATE SET body = EXCLUDED.body`, kind, domain, raw); err != nil {
			return fmt.Errorf("writing the %s of domain %q: %w", kind, domain, err)
		}
		docs, err := documents(ctx, tx.Tx, kind)
		if err != nil {
			return err
		}
		items, _ := union[T](s.log, docs)
		hash = hashItems(s.log, items)
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return hash, revision, nil
}

// domainItems returns the items of the domain's document of kind; a domain
// with no document reads as an empty array.
func domainItems[T any](ctx context.Context, s *store, kind, domain string) ([]T, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	doc := document{kind: kind, domain: domain}
	err = db.DB.QueryRowContext(ctx,
		`SELECT body FROM stub_domain_documents WHERE kind = $1 AND domain = $2`, kind, domain).Scan(&doc.body)
	if errors.Is(err, sql.ErrNoRows) {
		return []T{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the %s of domain %q: %w", kind, domain, err)
	}
	items, _ := union[T](s.log, []document{doc})
	return items, nil
}

// export returns the union of the documents of kind and its content hash.
func export[T any](ctx context.Context, s *store, kind string) ([]T, string, error) {
	db, err := s.open(ctx)
	if err != nil {
		return nil, "", err
	}
	docs, err := documents(ctx, db.DB, kind)
	if err != nil {
		return nil, "", err
	}
	items, _ := union[T](s.log, docs)
	return items, hashItems(s.log, items), nil
}

// status reads the revision and the documents in one REPEATABLE READ
// transaction, so the hashes, the revision, and the domains describe one
// committed state.
func (s *store) status(ctx context.Context) (st status, err error) {
	db, err := s.open(ctx)
	if err != nil {
		return status{}, err
	}
	err = db.RunInTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx bun.Tx) error {
			if err := tx.Tx.QueryRowContext(ctx,
				`SELECT revision FROM stub_state WHERE id = 1`).Scan(&st.revision); err != nil {
				return fmt.Errorf("reading the revision: %w", err)
			}
			if s.afterRevision != nil {
				s.afterRevision()
			}
			docs, err := documents(ctx, tx.Tx, "")
			if err != nil {
				return err
			}
			var policyDocs, pipDocs []document
			for _, d := range docs {
				if d.kind == kindPolicies {
					policyDocs = append(policyDocs, d)
				} else {
					pipDocs = append(pipDocs, d)
				}
			}
			policies, policyDomains := union[simplifiedPolicy](s.log, policyDocs)
			pips, pipDomains := union[simplifiedPIP](s.log, pipDocs)
			st.policiesHash = hashItems(s.log, policies)
			st.pipsHash = hashItems(s.log, pips)
			st.domains = mergeSorted(policyDomains, pipDomains)
			return nil
		})
	return st, err
}

// querier is what documents needs of a pool or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// documents reads the documents of kind, or of both kinds when kind is
// empty, sorted by domain in byte order.
func documents(ctx context.Context, q querier, kind string) ([]document, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT kind, domain, body FROM stub_domain_documents WHERE $1 = '' OR kind = $1`, kind)
	if err != nil {
		return nil, fmt.Errorf("reading the documents: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var docs []document
	for rows.Next() {
		var d document
		if err := rows.Scan(&d.kind, &d.domain, &d.body); err != nil {
			return nil, fmt.Errorf("reading the documents: %w", err)
		}
		docs = append(docs, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the documents: %w", err)
	}
	sort.SliceStable(docs, func(i, j int) bool { return docs[i].domain < docs[j].domain })
	return docs, nil
}

// union parses the body of each document and joins their items in the order
// of docs. A body that does not parse as an array of T is logged and its
// domain left out; union returns the domains it kept. The result is never
// nil, so an empty union hashes and serializes as `[]`.
func union[T any](log Logger, docs []document) ([]T, []string) {
	out := []T{}
	var domains []string
	for _, d := range docs {
		var items []T
		if err := json.Unmarshal(d.body, &items); err != nil {
			log.Errorf("the stored %s of domain %q do not parse, so the domain is left out: %v", d.kind, d.domain, err)
			continue
		}
		out = append(out, items...)
		domains = append(domains, d.domain)
	}
	return out, domains
}

// mergeSorted returns the names of a and b as one sorted list with no name
// twice.
func mergeSorted(a, b []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, list := range [][]string{a, b} {
		for _, name := range list {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// hashItems returns a short content hash of a collection. Hashing the
// re-marshalled value rather than the request body means the same policies
// uploaded with different whitespace or key order produce the same hash.
//
// A marshalling failure yields a blank hash, which PolicyPuller treats as
// "always changed": it re-fetches instead of caching a wrong identity.
func hashItems(log Logger, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		log.Errorf("hashing failed, serving a blank hash: %v", err)
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}
