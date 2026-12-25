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

package access

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/netcracker/qubership-core-lib-go/v3/logging"
)

// Platform logger names used for mandatory ADR-0095 refusal diagnostics, audit
// records, and CEF events when callers omit custom loggers in [Config].
const (
	RefusalLoggerName = "authz-policy-admin.refusal"
	AuditLoggerName   = "authz-policy-admin.audit"
	CEFLoggerName     = "authz-policy-admin.cef"
)

var platformStdoutMu sync.Mutex

// platformLogger writes mandatory ADR-0095 / ADR-0104 R30 WARN records directly
// in the qubership-core-lib-go platform log format without registering in
// logging's mutable level map, so LOG_LEVEL settings and concurrent
// configloader reloads can never suppress emission or race with Warnf.
type platformLogger struct {
	name string
	out  io.Writer
	now  func() time.Time
}

// NewDirectPlatformLogger returns a [Logger] that writes single-line WARN
// records directly to standard output in the platform log format under class
// name, bypassing the mutable logging level threshold so restrictive LOG_LEVEL
// settings and concurrent configloader reloads never suppress mandatory
// ADR-0095 / ADR-0104 R30 output.
func NewDirectPlatformLogger(name string) Logger {
	return newPlatformLogger(name, nil, time.Now)
}

func newPlatformLogger(name string, out io.Writer, now func() time.Time) Logger {
	if now == nil {
		now = time.Now
	}
	return &platformLogger{name: name, out: out, now: now}
}

func (p *platformLogger) Warnf(format string, args ...any) {
	rec := &logging.Record{
		PackageName: p.name,
		Time:        p.now(),
		Lvl:         logging.LvlWarn,
		Message:     fmt.Sprintf(format, args...),
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "[%s] [WARN] [request_id=-] [tenant_id=-] [thread=-] [class=%s] [x_channel_request_id=-] %s\n",
		rec.Time.Format(logging.TimeFormat),
		logging.ConstructCallerValueByRecord(rec),
		logging.JoinStringsWithSpace(logging.AssembleDefaultCustomLogFields(context.Background()), rec.Message),
	)
	platformStdoutMu.Lock()
	defer platformStdoutMu.Unlock()
	w := p.out
	if w == nil {
		w = os.Stdout
	}
	_, _ = w.Write(b.Bytes())
}

// RefusalEvent carries the sanitized attributes of one ADR-0095 refusal.
// ProviderID and Realm are populated only after the token signature verified
// (ADR-0091 R74, ADR-0095 R17). It never holds raw token text or unverified
// diagnostics.
type RefusalEvent struct {
	RequestID   string
	Method      string
	Path        string
	ClientIP    string
	Status      int
	ReasonCode  string
	ProviderID  string
	Realm       string
	WithinLimit bool
}

type loggerAuditSink struct {
	audit Logger
	cef   Logger
}

func (s *loggerAuditSink) RecordRefusal(ev RefusalEvent) {
	s.audit.Warnf("%s", FormatAuditRecord(ev))
	s.cef.Warnf("%s", FormatCEFEvent(ev))
}

// refuse emits an ADR-0095 refusal response, updates the refusal metric, logs
// one non-error application refusal line, and emits rate-limited audit and CEF
// records.
func (g *Guard) refuse(c fiber.Ctx, status int, code, providerID, realm, detail string) error {
	// Copy Fiber-backed strings before retaining them in RefusalEvent or the
	// limiter map so Guard stays safe under Fiber's default Immutable: false.
	reqID := strings.Clone(ensureRequestID(c, g.newRequestID))

	switch status {
	case http.StatusUnauthorized:
		if code == ReasonTokenMissing || code == ReasonTokenSchemeInvalid {
			c.Set(fiber.HeaderWWWAuthenticate, "Bearer")
		} else {
			c.Set(fiber.HeaderWWWAuthenticate, `Bearer error="invalid_token"`)
		}
	case http.StatusServiceUnavailable:
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds))
	}

	g.refusalsTotal.WithLabelValues(code).Inc()

	clientIP := strings.Clone(c.IP())
	withinLimit := g.limiter.allow(clientIP, code, g.now())

	ev := RefusalEvent{
		RequestID:   reqID,
		Method:      strings.Clone(c.Method()),
		Path:        strings.Clone(boundText(c.Path(), maxLogPathBytes)),
		ClientIP:    clientIP,
		Status:      status,
		ReasonCode:  code,
		ProviderID:  providerID,
		Realm:       realm,
		WithinLimit: withinLimit,
	}

	g.logRefusal(ev, detail)
	if withinLimit {
		g.auditSink.RecordRefusal(ev)
	}

	c.Status(status)
	c.Response().Header.SetNoDefaultContentType(true)
	return nil
}

func (g *Guard) logRefusal(ev RefusalEvent, detail string) {
	var b strings.Builder
	fmt.Fprintf(&b, "request refused: request_id=%q method=%q path=%q status=%d reason_code=%s",
		ev.RequestID, ev.Method, ev.Path, ev.Status, ev.ReasonCode)
	if ev.ProviderID != "" {
		fmt.Fprintf(&b, " provider=%q", ev.ProviderID)
		if ev.Realm != "" {
			fmt.Fprintf(&b, " realm=%q", ev.Realm)
		}
	}
	// ADR-0104 R30 / ADR-0091 R75: unverified iss detail on TOKEN_ISSUER_UNKNOWN
	// is included in the application log only while within the rate limit.
	if ev.ReasonCode == ReasonTokenIssuerUnknown && ev.WithinLimit && detail != "" {
		fmt.Fprintf(&b, " detail=%q", detail)
	}
	g.refusalLog.Warnf("%s", b.String())
}

// FormatAuditRecord formats ev as a single-line structured audit record
// (ADR-0095 R11, R17). Token source fields appear only when ev.ProviderID is
// non-empty (signature verified).
func FormatAuditRecord(ev RefusalEvent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "event=authz_refusal request_id=%q status=%d reason_code=%s method=%q path=%q client_ip=%q",
		ev.RequestID, ev.Status, ev.ReasonCode, ev.Method, ev.Path, ev.ClientIP)
	if ev.ProviderID != "" {
		fmt.Fprintf(&b, " provider=%q", ev.ProviderID)
		if ev.Realm != "" {
			fmt.Fprintf(&b, " realm=%q", ev.Realm)
		}
	}
	return b.String()
}

// FormatCEFEvent formats ev as a CEF v0 event (ADR-0095 R11, R17). Header
// fields and extension values are escaped so untrusted path characters cannot
// inject CEF fields. Token source appears only when ev.ProviderID is non-empty.
func FormatCEFEvent(ev RefusalEvent) string {
	severity := 5
	if ev.Status == http.StatusServiceUnavailable {
		severity = 7
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|Netcracker|authz-policy-admin|1.0|%s|Request refused|%d|requestId=%s requestMethod=%s request=%s src=%s outcome=Failure reason=%s",
		escapeCEFHeader(ev.ReasonCode),
		severity,
		escapeCEFExt(ev.RequestID),
		escapeCEFExt(ev.Method),
		escapeCEFExt(ev.Path),
		escapeCEFExt(ev.ClientIP),
		escapeCEFExt(ev.ReasonCode),
	)
	if ev.ProviderID != "" {
		source := ev.ProviderID
		if ev.Realm != "" {
			source += "/" + ev.Realm
		}
		fmt.Fprintf(&b, " cs1=%s cs1Label=tokenSource", escapeCEFExt(source))
	}
	return b.String()
}

func escapeCEFHeader(s string) string {
	return escapeCEF(s, '|')
}

func escapeCEFExt(s string) string {
	return escapeCEF(s, '=')
}

// escapeCEF escapes CEF delimiters (\, delimiter, \r, \n) and encodes invalid
// UTF-8 bytes as CEF-escaped hex sequences (\\xNN) so every emitted CEF line
// remains valid UTF-8 while preserving valid multi-byte Unicode verbatim.
func escapeCEF(s string, delimiter byte) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\\x%02x`, s[i])
			i++
			continue
		}
		if size == 1 {
			switch s[i] {
			case '\\', delimiter:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			case '\r':
				b.WriteString(`\r`)
			case '\n':
				b.WriteString(`\n`)
			default:
				b.WriteByte(s[i])
			}
			i++
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func ensureRequestID(c fiber.Ctx, gen func() string) string {
	id := c.GetRespHeader(fiber.HeaderXRequestID)
	if id == "" {
		id = c.Get(fiber.HeaderXRequestID)
	}
	if id == "" {
		id = gen()
	}
	c.Set(fiber.HeaderXRequestID, id)
	return id
}

func boundText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

type limiterKey struct {
	clientIP   string
	reasonCode string
}

type tokenBucket struct {
	credit time.Duration
	last   time.Time
}

// refusalLimiter enforces a bounded per-(clientIP, reasonCode) token bucket
// using exact integer duration credit to avoid floating-point drift across
// repeated denied requests (ADR-0095 R12, ADR-0104 R30).
type refusalLimiter struct {
	mu             sync.Mutex
	entries        *lru.Cache[limiterKey, *tokenBucket]
	refillInterval time.Duration
	maxCredit      time.Duration
}

func newRefusalLimiter(maxEntries, ratePerSec, burst int) (*refusalLimiter, error) {
	if ratePerSec <= 0 || burst <= 0 {
		return nil, fmt.Errorf("invalid refusal limiter rate=%d burst=%d", ratePerSec, burst)
	}
	if time.Second%time.Duration(ratePerSec) != 0 {
		return nil, fmt.Errorf("refusal limiter rate %d does not evenly divide 1s", ratePerSec)
	}
	cache, err := lru.New[limiterKey, *tokenBucket](maxEntries)
	if err != nil {
		return nil, err
	}
	interval := time.Second / time.Duration(ratePerSec)
	return &refusalLimiter{
		entries:        cache,
		refillInterval: interval,
		maxCredit:      time.Duration(burst) * interval,
	}, nil
}

func (l *refusalLimiter) allow(clientIP, reasonCode string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	key := limiterKey{clientIP: clientIP, reasonCode: reasonCode}
	b, ok := l.entries.Get(key)
	if !ok {
		b = &tokenBucket{credit: l.maxCredit, last: now}
		l.entries.Add(key, b)
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		if elapsed >= l.maxCredit-b.credit {
			b.credit = l.maxCredit
		} else {
			b.credit += elapsed
		}
		b.last = now
	}
	if b.credit < l.refillInterval {
		return false
	}
	b.credit -= l.refillInterval
	return true
}
