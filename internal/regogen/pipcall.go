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

package regogen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// A GENERAL or FILTERED PIP is a function of the module, pip_<Var>, whose
// value is the PIP's record; a clause that reads the PIP binds the record
// from it:
//
//	pip_<Var> := nc.pip.record(q, pip_send(q), <ID>) if q := input.pip_requests[<ID>]
//
// Go builds q before the query: the request nc.http.send sends, or {"state":
// <state>} where the agent makes no call, so the network is reached only from a
// clause that needs the PIP. nc.pip.record reads the response as the
// specification's general_value and resolve_pip do under the agent profile and
// returns the record. The rules of the request and of the response follow the
// specification's knobs of the agent profile, which the export of the tables
// does not carry; the comment in this file that lists those knobs names each.

// pipSendText is the function every module with a GENERAL or FILTERED PIP
// carries, after a blank line.
const pipSendText = "pip_send(q) := null if q." + queryState + "\n\npip_send(q) := nc.http.send(q) if not q." + queryState + "\n"

// pipText returns the function of the PIP of r.
func pipText(r *Ref) string {
	return fmt.Sprintf("pip_%s := nc.pip.record(q, pip_send(q), %s) if q := input.%s[%s]\n\n", r.Var,
		lit(r.ID), memberPIPRequests, lit(r.ID))
}

// compileReplyPath returns the path nc.pip.record selects from the body of the
// response of decl, without the $, as text and compiled: the jsonPath of a
// declaration of type JSON (jsonpath_types=JSON), where a path without $ starts
// at the root (jsonpath_no_dollar=ROOT) and a leading ['key'] step selects the
// member key ([jsonpath.CompileRootKey]); [rootPath] for the jsonPath $, which
// selects the whole body; "" and nil for a declaration whose body is the value.
// It fails for a path outside the subset [jsonpath] accepts.
func compileReplyPath(decl *policyir.PIP) (string, *jsonpath.Path, error) {
	jp := decl.JSONPath
	if jp == "" || decl.ReturnType != "JSON" {
		return "", nil, nil
	}
	switch {
	case jp == rootPath:
		// The empty path selects the root.
	case strings.HasPrefix(jp, "$"):
		jp = jp[1:]
	case !strings.HasPrefix(jp, "["):
		jp = "." + jp
	}
	path, err := jsonpath.CompileRootKey(strings.TrimPrefix(jp, rootPath))
	if err != nil {
		return "", nil, fmt.Errorf("jsonPath %q of PIP %s: %w", decl.JSONPath, decl.Name, err)
	}
	return jp, path, nil
}

// rootPath is the path of [compileReplyPath] that selects the whole body. Any other
// path starts with a step, . or [.
const rootPath = "$"

var (
	placeholderRE     = regexp.MustCompile(`\$\{([^}]+)\}`)
	fullPlaceholderRE = regexp.MustCompile(`^\$\{([^}]+)\}$`)
)

// The knobs of the specification's agent profile that the request and the
// response of a GENERAL or FILTERED PIP follow, with their values in this
// file, so that a search finds what a change of the profile touches:
//
//	remote_pip_subjects=observed, remote_pip_anonymous=ABSENT, remote_pip_refused=ERROR,
//	absent_request_attributes=null, request_attr_other_source=text, request_attr_in_text=as_written,
//	request_attr_list=as_written, request_attr_is_m2m=value,
//	request_attr_roles_empty=null, request_attr_resource_type=text,
//	request_attr_empty_pip=null, request_attr_empty_coll=empty, request_attr_local_raw=HEADER,
//	pip_http_method=doc, absent_url=NULL, url_null_value=as_written, url_resource_placeholder=ERROR,
//	url_reading=JAVA_URI, idiom_url_value_text=java, pip_forward_auth=own, pip_forward_tenant=param,
//	pip_forward_declared=present, pip_forward_trim=true, pip_forward_reserved=fixed,
//	header_lookup=fold, idiom_general_json=strict, jsonpath_types=JSON, json_without_jsonpath=body,
//	jsonpath_no_dollar=ROOT, jsonpath_selects_null=NULL, jsonpath_number_is_value=false,
//	general_object_state=PIP_NULL, general_string_state=PIP_NULL, raw_json_string=BODY,
//	general_bool_is_error=true, general_number_is_error=true, general_scalar_subset_value=true,
//	general_single_non_string_is_error=true, general_single_number_is_odd=true,
//	general_single_list_is_odd=true, pip_set_dedupe=true, idiom_pip_set_key=value,
//	pip_single_as_scalar=true, pip_one_call_per_request=false
//
// The functions depart from the profile eight times:
//
//   - A body that is not empty and is not one JSON value in valid UTF-8, such
//     as an HTML page or truncated JSON, fails the PIP, where the profile and
//     the recorded answers read it as a JSON string body, and so a null source.
//   - A url gets a value for ${subject.id} alone, and only a value of the
//     characters of [urlValueError] ([callURL]); any other placeholder or
//     value fails the PIP without a call, where the profile calls the url as
//     written, # or ? in the value included.
//   - That value is the subject's own id, where the profile reads a HEADER
//     PIP the tenant declares as subject.id.
//   - A url that [regobuiltins.CheckURL] refuses, such as one with a % that
//     starts no escape in its path, fails the PIP, where the profile calls
//     it. So does a url that puts ${subject.id} right after a %, or after a %
//     and one hex digit, which [callURL] refuses before it puts the value
//     in.
//   - A declaration that names Accept-Encoding or TE does not forward the
//     caller's: the agent reads the answer, so it asks for the codings it
//     decodes.
//   - Against pip_one_call_per_request=false, nc.http.send answers an equal
//     request of one decision request from its cache, so a PIP that two
//     operands read is called once. No answer is reused across decision
//     requests, whatever the declaration's cacheable says.
//   - Against request_attr_roles_empty=null, ${subject.roles} in
//     requestAttributes is [] where the claim realm_access.roles is []; it is
//     null, as in the profile, where the claim is missing or null.
//   - check/filter makes no call whose requestAttributes carry the resource
//     ([callPlan].readsResource), where the profile sends null in place of a
//     resource that the request does not have.

// pipPlaceholders returns the keys of the subject's operands that a call of
// the plan plan of decl puts into its request, which [Project] needs in
// [Request.Values]. The url puts in the subject's id alone ([callURL]); the
// requestAttributes count only where the call sends them ([callPlan].sources),
// and a placeholder of theirs that reads a PIP takes its value from
// [Request.Headers] or [Request.Claims] instead.
func pipPlaceholders(decl *policyir.PIP, plan *callPlan) []string {
	var keys []string
	if slices.ContainsFunc(placeholderRE.FindAllStringSubmatch(decl.URL, -1), func(m []string) bool {
		return m[1] == urlPlaceholder
	}) {
		keys = append(keys, specKey("subj", strings.TrimPrefix(urlPlaceholder, "subject.")))
	}
	for _, expr := range slices.Sorted(maps.Keys(plan.sources)) {
		if plan.sources[expr].kind != bodySubject || expr == "subject.isM2M" {
			continue
		}
		if k := specKey("subj", strings.TrimPrefix(expr, "subject.")); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// callPlan is what the declaration of a GENERAL or FILTERED PIP alone
// decides about its call ([planCall]). It is the one source of what a call
// sends: the placeholders a request resolves ([pipPlaceholders]), the body
// [pipCall] builds, and what the load checks ([gen.fitPIP]) all read body.
type callPlan struct {
	// sources holds one selection per placeholder, and exprs the placeholders
	// in the order of the requestAttributes. reply selects the
	// response, with jp identifying it in the generated rule.
	sources  map[string]bodyFit
	exprs    []string
	jp       string
	reply    *jsonpath.Path
	replyErr error
	// method is the HTTP method of the call.
	method string
	// body holds the requestAttributes a call sends, decoded, by key in
	// order, where sends is set; nil otherwise.
	body []callAttr
	// sends is set where a call carries its requestAttributes: the agent
	// makes it, its method is not GET, and [callURL] takes its url.
	sends bool
	// readsResource is set where the body of a call carries the resource or a
	// value from it, so the call differs between the items of a bulk request
	// and check/filter does not make it (ADR-0098 R31).
	readsResource bool
	// inFilter is set in the plans of the module of [GenerateFilter].
	inFilter bool
	// nullBody is set where the declaration has no requestAttributes, so a
	// call that sends them sends null.
	nullBody bool
	// noURL is set where the declaration has no url, so the agent makes no
	// call and the record has the state of a null body.
	noURL bool
	// refused says why no call can carry the declaration, "" where one can;
	// the record of such a call is ERROR, as of a failed source.
	refused string
	// urlErr says why [callURL] refuses the url of every call, nil where it
	// takes it: only ${subject.id} gets a value, of characters that complete
	// no escape, so a url refused for the value of [anyURLValue] is refused
	// for every value.
	urlErr error
}

// callAttr is one member of the requestAttributes of a call.
type callAttr struct {
	key   string
	value jsonvalue.Value
}

// planCall is the declaration half of [pipCall]: the method and the
// requestAttributes of every call of decl, whether the declaration alone
// keeps the agent from making it, and whether the call sends its
// requestAttributes. A requestAttributes value that is not JSON and an
// httpMethod that is not an HTTP token ([validMethod]) refuse every call,
// since the agent cannot send it. The generator plans each declaration once
// ([gen.plan]), and a module keeps the plans ([Module.plans]).
func planCall(decl *policyir.PIP, pips func(string) (*policyir.PIP, bool)) *callPlan {
	p := &callPlan{nullBody: decl.RequestAttributes == nil}
	p.jp, p.reply, p.replyErr = compileReplyPath(decl)
	var attrs []callAttr
	for _, k := range slices.Sorted(mapsKeys(decl.RequestAttributes)) {
		v, err := jsonvalue.Decode([]byte(decl.RequestAttributes[k]))
		if err != nil {
			// policyir keeps a value as compacted JSON
			p.refused = fmt.Sprintf("requestAttributes %q is not JSON", k)
			return p
		}
		attrs = append(attrs, callAttr{k, v})
	}
	method := decl.HTTPMethod
	if method == "" {
		method = "POST"
	}
	// the declared token is checked before the case is changed: ToUpper maps
	// letters outside ASCII, such as ſ (U+017F), to ASCII ones
	p.method = strings.ToUpper(method)
	switch {
	case decl.URL == "":
		p.noURL = true
	case !validMethod(method):
		p.refused = fmt.Sprintf("the httpMethod %q is not an HTTP method", decl.HTTPMethod)
	default:
		_, p.urlErr = callURL(decl.URL, anyURLValue)
	}
	p.sends = p.refused == "" && !p.noURL && p.method != "GET" && p.urlErr == nil
	if p.sends {
		p.body = attrs
		p.sources = make(map[string]bodyFit)
		for _, a := range attrs {
			mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value {
				if _, ok := p.sources[expr]; !ok {
					p.sources[expr] = bodySource(expr, pips)
					p.exprs = append(p.exprs, expr)
					p.readsResource = p.readsResource || p.sources[expr].kind == bodyResource
				}
				return nil
			})
		}
	}
	return p
}

// validMethod reports whether m is an HTTP token (RFC 9110, section 5.6.2),
// as a method must be for the HTTP client to send it.
func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		if !tokenChar(m[i]) {
			return false
		}
	}
	return true
}

// tokenChar reports whether c is a tchar of RFC 9110, section 5.6.2.
func tokenChar(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// pipCall returns the q of the PIP of r, which a predicate of check/filter
// reads, on req: that of [pipRequest.term], or ERROR for a call that would send
// a value over a limit ([pipRequest.tooBig]). Such a value fails the source
// alone (ADR-0098 R20), since no condition or target reads it.
func pipCall(r *Ref, req *Request) *ast.Term {
	p := readPIPRequest(r, req).withResource(req.Body)
	if _, err := p.tooBig(); err != nil {
		return stateCall(r.pip.Name, spectables.StateError)
	}
	return p.term(req)
}

// pipRequest holds what a request gives the call of a GENERAL or FILTERED PIP.
// Each value is read once: [pipRequest.term] sends the values that
// [pipRequest.tooBig] checks.
type pipRequest struct {
	decl *policyir.PIP
	plan *callPlan
	// state is the state of the record of a call that the subject or the
	// declaration alone rules out, "" for none.
	state spectables.State
	// values holds the value of each placeholder of the requestAttributes
	// that the call sends.
	values map[string]sentValue
	// url is the url of the call, or urlErr says why [callURL] refuses it. id
	// is the value of subject.id that the url takes, nil for none.
	url    string
	urlErr error
	id     jsonvalue.Value
	// headers are the headers of the request that the declaration forwards.
	headers [][2]string
	// tokenBytes is the length of the Incoming-Token that the declaration
	// forwards ([Request.IncomingTokenBytes]), 0 where the call carries none.
	tokenBytes int
}

// sentValue is the value that a placeholder puts into the requestAttributes
// of a call, or why the agent could not read it.
type sentValue struct {
	value   jsonvalue.Value
	refused readRefusal
}

// readPIPRequest reads what req gives the call of the PIP of r besides the
// values of the resource, which [pipRequest.withResource] adds.
func readPIPRequest(r *Ref, req *Request) *pipRequest {
	p := &pipRequest{decl: r.pip, plan: r.plan}
	if st, refused := remoteRefused(req); refused {
		p.state = st
		return p
	}
	switch {
	case p.plan.refused != "":
		p.state = spectables.StateError
		return p
	case p.plan.noURL:
		// no url, no call: the state of a null body
		p.state = spectables.StatePIPNull
		return p
	}
	// a call that sends no body, a GET among them, reads no placeholder
	p.values = make(map[string]sentValue, len(p.plan.exprs))
	for _, expr := range p.plan.exprs {
		if ph := p.plan.sources[expr]; ph.kind != bodyResource {
			v, why := placeholderValue(expr, req, ph)
			p.values[expr] = sentValue{v, why}
		}
	}
	p.url, p.urlErr = callURL(p.decl.URL, func(string) jsonvalue.Value {
		p.id = urlID(req)
		return p.id
	})
	for _, name := range strings.Split(p.decl.Headers, ",") {
		name = strings.TrimFunc(name, func(r rune) bool { return r <= ' ' })
		low := strings.ToLower(name)
		if name == "" || ownHeaders[low] {
			continue
		}
		if v, ok := req.Headers[low]; ok {
			p.headers = append(p.headers, [2]string{low, v})
		} else if low == "incoming-token" && req.IncomingTokenBytes > 0 {
			p.tokenBytes = req.IncomingTokenBytes
		}
	}
	return p
}

// withResource returns p with the values that the call reads from the resource
// of b, or p itself where it reads none. It leaves p unchanged, so the items
// of a bulk request share what they read of the subject.
func (p *pipRequest) withResource(b Body) *pipRequest {
	if p.state != "" || !p.plan.readsResource {
		return p
	}
	out := *p
	out.values = maps.Clone(p.values)
	for _, expr := range p.plan.exprs {
		if ph := p.plan.sources[expr]; ph.kind == bodyResource {
			v, why := bodyValue(nvResource, ph.resource(b))
			if o, ok := v.(*jsonvalue.Object); ok && o != nil {
				v = nil
			}
			out.values[expr] = sentValue{v, why}
		}
	}
	return &out
}

// refused returns the first placeholder whose value the agent could not read,
// with the refusal, for which the call must not be made.
func (p *pipRequest) refused() (string, readRefusal) {
	for _, expr := range p.plan.exprs {
		if why := p.values[expr].refused; why.kind != "" {
			return expr, why
		}
	}
	return "", readRefusal{}
}

// uncalled reports whether check/filter leaves the call out only because it
// would send the resource ([callPlan].readsResource).
func (p *pipRequest) uncalled() bool {
	_, why := p.refused()
	return p.plan.inFilter && p.plan.readsResource && p.state == "" && p.urlErr == nil && why.kind == ""
}

// tooBig returns the error of a request that puts a value over a limit of
// recordLimits into the call (ADR-0098 R25), and whether the value comes from
// the resource. A call that the agent does not make reads nothing (ADR-0098
// R22).
func (p *pipRequest) tooBig() (resource bool, err error) {
	if _, why := p.refused(); p.state != "" || p.urlErr != nil || why.kind != "" || p.uncalled() {
		return false, nil
	}
	for _, expr := range p.plan.exprs {
		if err := checkCarried(expr, p.values[expr].value); err != nil {
			return p.plan.sources[expr].kind == bodyResource, err
		}
	}
	for _, h := range p.headers {
		if err := checkCarried("the header "+h[0], h[1]); err != nil {
			return false, err
		}
	}
	if err := checkCarriedText("the header incoming-token", p.tokenBytes); err != nil {
		return false, err
	}
	return false, checkCarried(urlPlaceholder, p.id)
}

// term returns the request object of nc.http.send for the call, or the q of
// [stateCall] for a call the agent does not make: ERROR for one [planCall]
// refuses, a [refusedCall] for one whose url [callURL] refuses, and a
// [refusedBodyCall] for one whose requestAttributes read a value the agent
// could not read ([Resolved.refusedBy]). It is [stateUncalled] for a call that
// nothing else rules out and that check/filter does not make
// ([callPlan].readsResource).
func (p *pipRequest) term(req *Request) *ast.Term {
	if p.state != "" {
		return stateCall(p.decl.Name, p.state)
	}
	var body *ast.Term
	var key string
	if p.plan.sends {
		key, body = p.body(req)
	}
	if expr, why := p.refused(); p.urlErr != nil || why.kind != "" {
		sentBody := ""
		if p.plan.sends {
			if text, ok := body.Value.(ast.String); ok {
				sentBody = string(text)
			} else {
				sentBody = body.String()
			}
		}
		digest := regobuiltins.CallDigest(jsonvalue.Encode(urlID(req)), sentBody)
		if p.urlErr != nil {
			return refusedCall(p.decl.Name, p.urlErr.Error(), digest)
		}
		text := policyir.Textf("${%s} in requestAttributes: %s", expr, why.text())
		return refusedBodyCall(p.decl.Name, why.kind, text.String(), digest)
	}
	if p.uncalled() {
		return stateCall(p.decl.Name, stateUncalled)
	}
	headers := tenantHeaders(req)
	for _, h := range p.headers {
		headers.Insert(ast.StringTerm(h[0]), ast.StringTerm(h[1]))
	}
	items := [][2]*ast.Term{
		ast.Item(ast.StringTerm("method"), ast.StringTerm(p.plan.method)),
		ast.Item(ast.StringTerm("url"), ast.StringTerm(p.url)),
		ast.Item(ast.StringTerm("headers"), ast.NewTerm(headers)),
		ast.Item(ast.StringTerm("raise_error"), ast.BooleanTerm(false)),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(p.decl.Name)),
	}
	if p.plan.sends {
		items = append(items, ast.Item(ast.StringTerm(key), body))
	}
	if p.tokenBytes > 0 {
		items = append(items, ast.Item(ast.StringTerm(regobuiltins.ForwardIncomingToken), ast.BooleanTerm(true)))
	}
	return ast.ObjectTerm(items...)
}

// body returns the body of the call and the member of its q that holds it. It
// keeps a large body as one JSON string, shared by PIPs that send the same
// body for this resource. Small bodies keep their structured form so a Rego
// mock can inspect individual attributes.
func (p *pipRequest) body(req *Request) (string, *ast.Term) {
	var attrs jsonvalue.Value
	if !p.plan.nullBody {
		o := jsonvalue.NewObject()
		for _, a := range p.plan.body {
			o.Set(a.key, mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value { return p.values[expr].value }))
		}
		attrs = o
	}
	body := jsonvalue.NewObject()
	body.Set("requestAttributes", attrs)
	if _, small := jsonvalue.EncodeLimit(body, 1024); small {
		return "body", jsonTerm(body)
	}
	text := jsonvalue.EncodeRequest(body)
	term := req.preparedBodies[text]
	if term == nil {
		term = ast.StringTerm(text)
		if req.preparedBodies == nil {
			req.preparedBodies = make(map[string]*ast.Term)
		}
		req.preparedBodies[text] = term
	}
	return regobuiltins.EncodedBody, term
}

// urlID returns the value ${subject.id} puts into the url of a call for
// the subject of req, nil where [noValue] gives subject.id no value there.
func urlID(req *Request) jsonvalue.Value {
	id := req.Values[keySubjID]
	if noValue(nvSubjectScalar, id.State, inURL) != formValue {
		return nil
	}
	return id.Value
}

// checkSubjectID returns the error of a request whose subject.id, over a limit
// of recordLimits, the call q of [subjectCall] sends.
func checkSubjectID(req *Request, q *ast.Term) error {
	if _, noCall, err := callState(q); err != nil || noCall {
		return err
	}
	return checkCarried(urlPlaceholder, req.Values[keySubjID].Value)
}

// urlPlaceholder is the one placeholder a url of a PIP gets a value for.
const urlPlaceholder = "subject.id"

// callURL returns the url to call for a PIP declared with url, with
// ${subject.id} replaced by what value returns for it. value returns nil
// where the subject has no value.
//
// callURL returns an error, and the agent makes no call, where:
//
//   - the url holds another placeholder, which the legacy service either
//     refuses at save or leaves as written;
//   - the url holds ${subject.id} before its path, where the value would
//     name the host the agent's token goes to;
//   - the url holds ${subject.id} in its fragment, which the request does
//     not carry;
//   - the url before ${subject.id} holds a % that two hex digits do not
//     follow ([regobuiltins.OpenEscapes]): right before the placeholder, a
//     value put in would complete the escape;
//   - ${subject.id} has no value, or a value [subjectIDText] refuses;
//   - [regobuiltins.CheckURL] refuses the url built.
//
// The error names the placeholder, or the first character of the value it
// refuses, and not the value, which comes from the caller.
func callURL(url string, value func(expr string) jsonvalue.Value) (string, error) {
	path := urlPathStart(url)
	fragment := len(url)
	if i := strings.IndexByte(url[path:], '#'); i >= 0 {
		fragment = path + i
	}
	var b strings.Builder
	last := 0
	for _, loc := range placeholderRE.FindAllStringIndex(url, -1) {
		b.WriteString(url[last:loc[0]])
		last = loc[1]
		m := url[loc[0]:loc[1]]
		if m[2:len(m)-1] != urlPlaceholder {
			return "", fmt.Errorf("the url holds %s, and only ${%s} gets a value in a url", m, urlPlaceholder)
		}
		if loc[0] < path {
			return "", fmt.Errorf("the url holds %s before its path, where no value is put", m)
		}
		if loc[0] > fragment {
			return "", fmt.Errorf("the url holds %s in its fragment, where no value is put", m)
		}
		// a value put right after % or % and one hex digit would complete
		// the escape, so the url up to here has to pass as it stands
		if regobuiltins.OpenEscapes(url[:loc[0]]) {
			return "", fmt.Errorf("the url holds a %% that two hex digits do not follow before %s", m)
		}
		v := value(urlPlaceholder)
		if v == nil {
			return "", fmt.Errorf("%s has no value to put in the url", m)
		}
		s, err := subjectIDText(v)
		if err != nil {
			return "", fmt.Errorf("the value of %s %w", m, err)
		}
		b.WriteString(s)
	}
	b.WriteString(url[last:])
	s := b.String()
	if err := regobuiltins.CheckURL(s); err != nil {
		return "", err
	}
	return s, nil
}

// subjectIDText returns the text that the value v of subject.id puts into a
// url, or why none does: v is not a string, or [urlValueError] refuses it.
// ADR-0098 R16 and R18 ask for a string, so the number 7 is refused where
// the string "7" is not.
func subjectIDText(v jsonvalue.Value) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errors.New("is not a string")
	}
	return s, urlValueError(s)
}

// urlValueError returns why the text s of a value does not go into a url,
// nil where it does: it is empty, it is . or .., or it holds a character
// other than the unreserved ones of RFC 3986, A to Z, a to z, 0 to 9, -, .,
// _, and ~. Such a value stands as written where percent-encoding would
// give the same text, so the url is the one the legacy service calls; and it
// can make no other path, query, or fragment of the url than the one the
// declaration writes.
func urlValueError(s string) error {
	switch s {
	case "":
		return errors.New("is empty")
	case ".", "..":
		return fmt.Errorf("is %q, which names another segment of the path", s)
	}
	for _, r := range s {
		if !unreserved(r) {
			return fmt.Errorf("holds %q, which a value in a url may not hold", string(r))
		}
	}
	return nil
}

// unreserved reports whether r is an unreserved character of RFC 3986.
func unreserved(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
		r == '-' || r == '.' || r == '_' || r == '~'
}

// urlPathStart returns the offset in url, a url as a declaration writes it,
// where its path begins: past the host of a url with a scheme, and the end of
// a url without a scheme of its own, so that [pipCall] puts no value into
// such a url.
func urlPathStart(url string) int {
	if i := strings.Index(url, "://"); i >= 0 {
		if j := strings.IndexAny(url[i+3:], "/?#"); j >= 0 {
			return i + 3 + j
		}
	}
	return len(url)
}

// ownHeaders are the headers of a PIP call, by lower-case name, that the
// agent sets and a declaration does not forward from the caller: the
// agent's token, the tenant, the request id, and the content codings the
// agent reads the answer in. A caller's Accept-Encoding would ask the PIP
// for a coding such as br that the agent cannot decode, and fail the PIP.
var ownHeaders = map[string]bool{"authorization": true, "tenant": true, "x-request-id": true,
	"accept-encoding": true, "te": true}

func mapsKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// tenantHeaders returns the headers every call the agent makes for req
// starts from: the tenant of req in Tenant, or none where req has no tenant.
func tenantHeaders(req *Request) ast.Object {
	headers := ast.NewObject()
	if req.Tenant != "" {
		headers.Insert(ast.StringTerm("Tenant"), ast.StringTerm(req.Tenant))
	}
	return headers
}

// subjectCall returns the q of the call the agent makes to the service at
// base for the subject of req, for the source pip: a GET with no body and
// with [tenantHeaders], of the url that joins base, before, the subject.id
// of req, as written, and after. Without base or a subject.id
// value ([noValue] gives formFail for every state without one, ADR-0098 R18),
// it returns a [stateCall] of state ERROR. An id that [subjectIDText] refuses,
// as it does for a placeholder in the url of a PIP, gives a [refusedCall], so
// the refusal counts under the outcome url.
func subjectCall(req *Request, pip, base, before, after string) *ast.Term {
	id := req.Values[keySubjID]
	if base == "" || noValue(nvSubjectScalar, id.State, inPath) != formValue {
		return stateCall(pip, spectables.StateError)
	}
	seg, err := subjectIDText(id.Value)
	if err != nil {
		return refusedCall(pip, "subject.id "+err.Error(), regobuiltins.CallDigest(base, jsonvalue.Encode(id.Value)))
	}
	url, err := subjectURL(base, before, seg, after)
	if err != nil {
		return refusedCall(pip, err.Error(), regobuiltins.CallDigest(base, jsonvalue.Encode(id.Value)))
	}
	return ast.ObjectTerm(
		ast.Item(ast.StringTerm("method"), ast.StringTerm("GET")),
		ast.Item(ast.StringTerm("url"), ast.StringTerm(url)),
		ast.Item(ast.StringTerm("headers"), ast.NewTerm(tenantHeaders(req))),
		ast.Item(ast.StringTerm("raise_error"), ast.BooleanTerm(false)),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(pip)))
}

// subjectURL joins the url of a [subjectCall]: base without its trailing
// slashes, before, the path segment seg of the subject, and after. It returns
// an error, and the agent makes no call, where base holds a query or a
// fragment, which would take in the appended path, or where
// [regobuiltins.CheckURL] refuses the url built.
func subjectURL(base, before, seg, after string) (string, error) {
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		return "", fmt.Errorf("the url holds %q, and the agent appends the path of the call to it: "+
			"declare the url without a query and a fragment", base[i:i+1])
	}
	url := strings.TrimRight(base, "/") + before + seg + after
	if err := regobuiltins.CheckURL(url); err != nil {
		return "", err
	}
	return url, nil
}

// queryState names the member of the q of a call the agent does not make that
// holds the state of its record.
const queryState = "state"

// queryBody names the member of the q of a call the agent refuses to make for
// its requestAttributes that holds the kind of the refusal
// ([refusedBodyCall]).
const queryBody = "attributes"

// queryWhy names the member of the q of a refused call that holds the reason
// ([refusedCall]).
const queryWhy = "why"

// stateUncalled is the state of a GENERAL or FILTERED PIP that check/filter
// does not call because the call would send an attribute of the resource: the
// value is unknown (item 11 of the unknown values of ADR-0098), and no source
// failed. The specification's tables do not hold it; [gen.compareUncalled]
// gives a comparison its outcome there.
const stateUncalled spectables.State = "UNCALLED"

// stateCall returns the q of a call of the source pip the agent does not
// make, whose record has the state st.
func stateCall(pip string, st spectables.State) *ast.Term {
	return ast.ObjectTerm(ast.Item(ast.StringTerm(queryState), ast.StringTerm(string(st))),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(pip)))
}

// refusedCall returns the q of a call of the source pip the agent does not
// make because its url, or a value put into it, is refused for why: its
// record has the state ERROR, and [failedCall] logs why. call is the
// [regobuiltins.CallDigest] of the call, which tells refused calls apart
// and carries no value of the caller.
func refusedCall(pip, why, call string) *ast.Term {
	q := stateCall(pip, spectables.StateError)
	q.Value.(ast.Object).Insert(ast.StringTerm(queryWhy), ast.StringTerm(why))
	q.Value.(ast.Object).Insert(ast.StringTerm("call"), ast.StringTerm(call))
	return q
}

// refusedBodyCall is [refusedCall] for a call of pip that the agent does not
// make because the agent could not read a value of its requestAttributes, for
// a refusal of kind.
func refusedBodyCall(pip string, kind refusalKind, why, call string) *ast.Term {
	q := refusedCall(pip, why, call)
	q.Value.(ast.Object).Insert(ast.StringTerm(queryBody), ast.StringTerm(string(kind)))
	return q
}

// callState returns the state of q, a call the agent does not make, and
// true; false for a call it makes.
func callState(q *ast.Term) (spectables.State, bool, error) {
	s := q.Get(ast.StringTerm(queryState))
	if s == nil {
		return "", false, nil
	}
	st, ok := s.Value.(ast.String)
	if !ok {
		return "", false, fmt.Errorf("the state %v is not a string", s)
	}
	return spectables.State(st), true, nil
}

// failedCall returns the function [sourceRecord] calls where the record of
// the call q ends in state ERROR, whether the call was not made, failed, or
// answered what the source cannot read: it records the source q names as
// failed ([regobuiltins.NoteFailed]), so that the reason of a denial names it,
// and, for a call refused for its url ([refusedCall]), logs why
// ([regobuiltins.NoteRefused]), or for its requestAttributes
// ([regobuiltins.NoteRefusedBody]).
func failedCall(bctx rego.BuiltinContext, q *ast.Term) func() {
	return func() { noteFailedCall(bctx.Context, q) }
}

// noteFailedCall records the source the call q names as failed in ctx and,
// for a refused call, logs why: the work of [failedCall], for a
// caller outside a built-in such as check/filter's substitution.
func noteFailedCall(ctx context.Context, q *ast.Term) {
	t := q.Get(ast.StringTerm("pip"))
	if t == nil {
		return
	}
	pip, _ := t.Value.(ast.String)
	if w := q.Get(ast.StringTerm(queryWhy)); w != nil {
		why, _ := w.Value.(ast.String)
		if k := q.Get(ast.StringTerm(queryBody)); k != nil {
			kind, _ := k.Value.(ast.String)
			regobuiltins.NoteRefusedBody(ctx, q, string(pip), string(kind), string(why))
			return
		}
		regobuiltins.NoteRefused(ctx, q, string(pip), string(why))
		return
	}
	regobuiltins.NoteFailed(ctx, string(pip))
}

// remoteRefused returns the state of a GENERAL or FILTERED PIP the agent
// does not call for the subject of req: ABSENT for a subject of type
// ANONYMOUS, and ERROR for any other type but USER.
func remoteRefused(req *Request) (spectables.State, bool) {
	switch {
	case req.isUser():
		return "", false
	case req.Values[keySubjType].Value == typeAnonymous:
		return spectables.StateAbsent, true
	}
	return spectables.StateError, true
}

// mapAttrPlaceholders returns v with each string that is one placeholder of
// the subject or the resource, in v or in an object v holds at any depth,
// replaced by f of the placeholder's expression. A placeholder of another
// source, a string with a placeholder among other text, and a list stay as
// written.
func mapAttrPlaceholders(v jsonvalue.Value, f func(expr string) jsonvalue.Value) jsonvalue.Value {
	switch x := v.(type) {
	case string:
		m := fullPlaceholderRE.FindStringSubmatch(x)
		if m == nil || !strings.HasPrefix(m[1], "subject.") && !strings.HasPrefix(m[1], "resource") {
			return x
		}
		return f(m[1])
	case *jsonvalue.Object:
		o := jsonvalue.NewObject()
		for _, k := range x.Keys() {
			e, _ := x.Get(k)
			o.Set(k, mapAttrPlaceholders(e, f))
		}
		return o
	}
	return v
}

// placeholderValue returns the value expr, which reads no resource, puts into
// the requestAttributes of a call, nil for none, as the
// specification's lookup_placeholder reads it, and the refusal of the value
// ([Resolved.refusedBy]). [bodySource] decides what expr reads: a PIP that
// [attrPIP] names gives the value as its declaration reads it; any other
// subject placeholder reads the subject as a condition does
// ([subjectPlaceholder]).
func placeholderValue(expr string, req *Request, ph bodyFit) (jsonvalue.Value, readRefusal) {
	switch ph.kind {
	case bodySubject:
		return subjectPlaceholder(expr, req)
	case bodyResourceType:
		return "${resourceType}", readRefusal{}
	}
	fit, p := ph.fit, ph.fit.decl
	if fit.state != "" {
		return bodyValue(fit.src, fit.resolved())
	}
	if p.Type == policyir.PIPHeader {
		// the header as it stands, unsplit, or the default
		if h := req.Headers[strings.ToLower(p.Header)]; h != "" {
			return h, readRefusal{}
		}
		noHeader, _ := bodyValue(nvHeader, Resolved{State: spectables.StatePIPEmpty})
		if ph.local.failsWithoutLookup() {
			return bodyValue(nvHeader, ph.local.fallback)
		}
		if p.DefaultValue == "" {
			return noHeader, readRefusal{}
		}
		d, err := jsonvalue.Decode([]byte(p.DefaultValue))
		if err != nil || d == "" {
			// an empty text is no default, as for a TOKEN PIP (ADR-0098 R20)
			return noHeader, readRefusal{}
		}
		// ph.local holds the default split into items, each of which may be
		// within the limit that the whole string is over
		if over := overLimits(d, recordLimits); over != withinLimits {
			return nil, readRefusal{kind: refusedDefault, words: limitWords[over]}
		}
		return d, readRefusal{}
	}
	// the claim, whether or not a condition reads the PIP
	return bodyValue(nvToken, ph.local.token(req.Claims, claimBody))
}

// bodyKind is what a placeholder of requestAttributes reads ([bodySource]).
type bodyKind int

const (
	// bodySubject reads one of [bodyAttrs], as a condition does.
	bodySubject bodyKind = iota
	// bodyPIP reads a PIP that [attrPIP] names, or nothing where [bodySource]
	// refuses the placeholder.
	bodyPIP
	// bodyResourceType puts in the placeholder ${resourceType} as written.
	bodyResourceType
	// bodyResource reads a path of the resource, or the whole resource.
	bodyResource
)

// bodyFit is what the declarations decide about a placeholder of
// requestAttributes ([bodySource]).
type bodyFit struct {
	kind bodyKind
	// fit is what [declSource] gives for the PIP a bodyPIP placeholder reads.
	fit sourceFit
	// path selects a resource value. It is nil for the whole resource and for
	// a path outside the subset.
	path *jsonpath.Path
	// local is the source of the TOKEN or HEADER PIP a bodyPIP placeholder
	// reads, nil where fit decides its state.
	local *localSource
	// err is set where the path of a bodyResource placeholder, or the claim
	// of the TOKEN PIP a bodyPIP placeholder reads, is outside the subset
	// package jsonpath reads.
	err error
	// whole is set for the placeholder ${resource}, which reads the whole
	// resource.
	whole bool
}

// bodyAttrs are the attributes of the subject that a placeholder of
// requestAttributes reads (ADR-0098 R20).
var bodyAttrs = map[string]bool{
	"subject.id": true, "subject.name": true, "subject.type": true, "subject.roles": true, "subject.scopes": true,
	"subject.serviceAccount": true, "subject.isM2M": true,
}

// bodySource is the declaration half of [placeholderValue]: what the
// declarations decide about the placeholder expr of requestAttributes, which
// starts with subject. or resource. A subject placeholder reads a HEADER or
// TOKEN PIP that [attrPIP] names, as [declSource] gives it, or one of
// [bodyAttrs]. Any other is refused ([sourceFit.refused]), with no declaration
// in its fit, whatever its value would be. A TOKEN PIP that is not isolated
// reads its claim through [claimPath], a HEADER or TOKEN PIP that is not
// isolated has its source prepared by [newLocalSource], and a resource
// placeholder its path through [regobuiltins.CompilePath].
func bodySource(expr string, pips func(string) (*policyir.PIP, bool)) bodyFit {
	refuse := func(why policyir.Text) bodyFit {
		return bodyFit{kind: bodyPIP, fit: sourceFit{src: nvUndeclared, state: spectables.StateError, refused: true, why: why}}
	}
	switch {
	case strings.HasPrefix(expr, "subject."):
		p, ok := attrPIP(expr, pips)
		switch {
		case !ok && bodyAttrs[expr]:
			return bodyFit{kind: bodySubject}
		case !ok:
			return refuse(policyir.Textf("it names neither an attribute of the subject that a call carries " +
				"nor a HEADER or TOKEN PIP that the tenant declares"))
		case !p.MayBe(policyir.PIPHeader) && !p.MayBe(policyir.PIPToken):
			return refuse(policyir.Textf("it names a %s PIP, and a call carries only the value of a HEADER or TOKEN PIP", typeOf(p)))
		}
		out := bodyFit{kind: bodyPIP, fit: declSource(expr, pips)}
		if out.fit.state == "" {
			out.local = newLocalSource(p)
		}
		if out.fit.state == "" && p.Type == policyir.PIPToken {
			_, out.err = claimPath(p)
		}
		return out
	case expr == "resourceType":
		return bodyFit{kind: bodyResourceType}
	}
	path := strings.TrimPrefix(expr, "resource")
	if path == "" {
		return bodyFit{kind: bodyResource, whole: true}
	}
	c, err := regobuiltins.CompilePath(policyir.ResourcePath(path))
	return bodyFit{kind: bodyResource, path: c, err: err}
}

// resource returns the value of the bodyResource placeholder ph over the
// resource of b: ABSENT where b carries none or the path is outside the
// subset.
func (ph bodyFit) resource(b Body) Resolved {
	switch {
	case !b.HasResource:
		return Resolved{State: spectables.StateAbsent}
	case ph.whole:
		return Resolved{State: spectables.StateValue, Value: b.Resource}
	case ph.err != nil:
		return Resolved{State: spectables.StateAbsent}
	}
	return selection(b.Resource, ph.path)
}

// attrPIP returns the PIP that the placeholder expr of requestAttributes
// names, and false where the tenant declares none under that name. The PIP may
// be isolated ([policyir.PIP.Isolated]). A PIP named like one of [bodyAttrs] is
// never named: the placeholder reads the attribute (ADR-0098 R20).
func attrPIP(expr string, pips func(string) (*policyir.PIP, bool)) (*policyir.PIP, bool) {
	p, ok := pips(expr)
	if !ok || bodyAttrs[expr] {
		return nil, false
	}
	return p, true
}

// subjectPlaceholder returns the value that expr, one of [bodyAttrs], puts into
// the requestAttributes of a call, nil for none, read from the subject alone,
// never from a PIP the tenant declares under that name.
func subjectPlaceholder(expr string, req *Request) (jsonvalue.Value, readRefusal) {
	if expr == "subject.isM2M" {
		return req.M2M, readRefusal{}
	}
	v, ok := req.Values[specKey("subj", strings.TrimPrefix(expr, "subject."))]
	if !ok {
		return nil, readRefusal{}
	}
	return bodyValue(subjectSource(expr), v)
}

// bodyValue returns the value a placeholder whose source src resolved to v
// puts into a call: its value, or the form [noValue] gives for a call's
// body, [] for formEmpty and nil otherwise. It also returns v.refusedBy: a
// value the agent could not read has no form, and the call is not made.
func bodyValue(src nvSource, v Resolved) (jsonvalue.Value, readRefusal) {
	if v.refusedBy.kind != "" {
		return nil, v.refusedBy
	}
	switch noValue(src, v.State, inBody) {
	case formValue:
		return v.Value, readRefusal{}
	case formEmpty:
		return []jsonvalue.Value{}, readRefusal{}
	}
	return nil, readRefusal{}
}

// jsonTerm returns the term of a JSON value.
func jsonTerm(v jsonvalue.Value) *ast.Term {
	switch x := v.(type) {
	case nil:
		return ast.NullTerm()
	case bool:
		return ast.BooleanTerm(x)
	case jsonvalue.Number:
		return ast.NumberTerm(json.Number(x))
	case string:
		return ast.StringTerm(x)
	case []jsonvalue.Value:
		terms := make([]*ast.Term, len(x))
		for i, e := range x {
			terms[i] = jsonTerm(e)
		}
		return ast.ArrayTerm(terms...)
	case *jsonvalue.Object:
		o := ast.NewObject()
		for _, k := range x.Keys() {
			e, _ := x.Get(k)
			o.Insert(ast.StringTerm(k), jsonTerm(e))
		}
		return ast.NewTerm(o)
	}
	return ast.NullTerm()
}

// PIPRecordDecl declares nc.pip.record as generated modules call it.
var PIPRecordDecl = &ast.Builtin{
	Name: "nc.pip.record",
	Decl: types.NewFunction(types.Args(
		types.Named("q", types.A), types.Named("response", types.A), types.Named("id", types.S)),
		types.Named("record", types.NewObject(nil, types.NewDynamicProperty(types.S, types.A)))),
}

func pipRecordFunction() func(*rego.Rego) {
	return rego.Function3(&rego.Function{Name: PIPRecordDecl.Name, Decl: PIPRecordDecl.Decl},
		func(bctx rego.BuiltinContext, q, resp, id *ast.Term) (*ast.Term, error) {
			return answerRecord(bctx, PIPRecordDecl.Name, q, resp, id, func(r Read) (Resolved, error) {
				return pipResolve(bctx, resp, r.pipPath)
			})
		})
}

// answerRecord returns the record of the operand id for the value resolve
// reads from resp, the answer to the call q, by the built-in fn. The record is
// kept for the input, and for an item of a bulk request shared with the
// items whose calls get one answer ([records.answer]); it counts against the
// memory of the decision request. Each item notes the failure of a shared
// record for itself. A refusal counts once for each distinct call.
func answerRecord(bctx rego.BuiltinContext, fn string, q, resp, id *ast.Term,
	resolve func(Read) (Resolved, error)) (*ast.Term, error) {
	in, r, err := operandOf(bctx, fn, id)
	if err != nil {
		return nil, err
	}
	if r.Ref == nil {
		return nil, rego.NewHaltError(fmt.Errorf("%s(%v) of an operand the request does not read", fn, id))
	}
	failed := failedCall(bctx, q)
	if st, ok, err := callState(q); err != nil {
		return nil, fmt.Errorf("%s: %w", fn, err)
	} else if ok {
		return sourceRecord(r, Resolved{State: st}, failed, func(refusal) {}).term(nil), nil
	}
	var pip ast.String
	if t := q.Get(ast.StringTerm("pip")); t != nil {
		pip, _ = t.Value.(ast.String)
	}
	build := func(failed func(), refused func(refusal)) (rec Record, err error) {
		v, err := resolve(r)
		if err != nil {
			return rec, err
		}
		if v.refusedBy.kind == refusedWork {
			refused(refusal{regobuiltins.RefusedTooBigValue, refusedSelection})
		}
		if cannotFitRecord(bctx.Context, r, v) {
			refused(refusal{reason: regobuiltins.RefusedTooBigRecord})
			failed()
			return record(r, Resolved{State: spectables.StateError}), nil
		}
		return sourceRecord(r, v, failed, refused), nil
	}
	key, body := recordKey(fn, resp, r)
	return in.records.answer(bctx.Context, key, regobuiltins.CallKey(bctx.Context, q), body, string(pip), failed, build)
}

// replyPath returns the path jp as the module compiled it at load, and compiles
// it where the evaluation has no module.
func replyPath(bctx rego.BuiltinContext, jp string) (*jsonpath.Path, error) {
	if bctx.Context != nil {
		if in, ok := bctx.Context.Value(inputKey{}).(*Input); ok && in.module != nil {
			if p := in.module.replyPaths[jp]; p != nil {
				return p, nil
			}
		}
	}
	return regobuiltins.CompileRootKeyPath(strings.TrimPrefix(jp, rootPath))
}

// pipResolve returns the value of a GENERAL or FILTERED PIP whose call
// answered resp, an object of nc.http.send: ERROR for an answer
// [regobuiltins.ReadAnswer] reads as failed, a null body for an empty one,
// and otherwise the value the body or its path jp selects, read as the
// specification's resolve_pip reads it.
func pipResolve(bctx rego.BuiltinContext, resp *ast.Term, jp string) (Resolved, error) {
	var path *jsonpath.Path
	if jp != "" {
		var err error
		path, err = replyPath(bctx, jp)
		if err != nil {
			return Resolved{}, err
		}
	}
	return readPIPResponse(bctx, resp, path, maxValueElements+1)
}

// readPIPResponse keeps at most stop distinct elements for a record, as
// [readPIPValue] does.
func readPIPResponse(bctx rego.BuiltinContext, resp *ast.Term, path *jsonpath.Path, stop int) (Resolved, error) {
	v, err := selectPIPValue(bctx, resp, path)
	if err != nil || v.Value == nil {
		return v, err
	}
	return readPIPValue(v.Value, stop), nil
}

// selectPIPValue returns in state VALUE what path selects from the answer
// resp, the whole body for a nil path, as [readPIPValue] takes it: a path that
// can select several places gives the list of what it selected, as a path to a
// list in the body does. An answer without a value has no Value either: its
// state is ERROR for a failed call and for a selection that stopped at the work
// limit, and PIP_NULL otherwise, also where the path selects nothing.
func selectPIPValue(bctx rego.BuiltinContext, resp *ast.Term, path *jsonpath.Path) (Resolved, error) {
	ans, err := regobuiltins.ReadAnswer(bctx, resp)
	if err != nil {
		return Resolved{}, fmt.Errorf("nc.pip.record: %w", err)
	}
	if ans.Failed {
		return Resolved{State: spectables.StateError}, nil
	}
	v := ans.Body
	if path == nil {
		switch v.(type) {
		case *jsonvalue.Object, string:
			// an object or a string as the whole body reads as a null body
			v = nil
		}
	} else if v != nil {
		sel := path.Select(v)
		l, _ := sel.Value.([]jsonvalue.Value)
		switch {
		case sel.Kind == jsonpath.KindTooLarge:
			return Resolved{State: spectables.StateError, refusedBy: readRefusal{kind: refusedWork}}, nil
		case sel.Kind == jsonpath.KindOne, sel.Kind == jsonpath.KindMany && len(l) > 0:
			v = sel.Value
		default:
			v = nil
		}
	}
	if v == nil {
		return Resolved{State: spectables.StatePIPNull}, nil
	}
	return Resolved{State: spectables.StateValue, Value: v}, nil
}

// readPIPValue reads v, the value that the answer of a PIP or a claim gives an
// operand, and keeps at most stop distinct elements of a list. One past the limit is enough for
// sourceRecord to refuse the value. A filter passes zero to read all distinct
// elements. An answer that repeats one value, a list included, gives that value,
// except that one that repeats null reads as [null].
func readPIPValue(v jsonvalue.Value, stop int) Resolved {
	switch x := v.(type) {
	case []jsonvalue.Value:
		l := dedupeUntil(x, stop)
		switch len(l) {
		case 0:
			return Resolved{State: spectables.StatePIPEmpty}
		case 1:
			if _, text := l[0].(string); l[0] == nil || len(x) == 1 && !text {
				// [null], [null, null], [true], [{"k": "v"}], [5], [[1]]: a
				// collection operator reads the list, any other operator a failed
				// PIP
				return Resolved{State: spectables.StateSingleOdd, Value: l}
			}
			return Resolved{State: spectables.StateValue, Value: l[0]}
		}
		return Resolved{State: spectables.StateValue, Value: l, PIPList: true}
	}
	return Resolved{State: spectables.StateValue, Value: v}
}

// repeatKey returns a text that two elements of a list share exactly when the
// second is a repeat of the first (ADR-0083 R11): a number is one element by the
// value that == compares ([inputNumberValue]), so 5 and 5.0 are one, as two
// fractions of one double are, and any other element is one by [typedKey], so 1
// and true are two. Legacy keys every element, a number included, by its JSON
// type and text, so for it a GENERAL answer [5, 5.0] is two values, where for
// the agent it is the one value 5. A number longer than maxTextBytes is one
// element by its text, so it is not dropped as the repeat of a shorter spelling
// and its record is refused ([record]) whichever comes first.
func repeatKey(e jsonvalue.Value) string {
	if n, ok := e.(jsonvalue.Number); ok && len(n) <= maxTextBytes {
		return "n" + inputNumberValue(n)
	}
	return typedKey(e)
}

// dedupe returns l without the repeats of an element ([repeatKey]), the first
// of each kept as written, not as a normalized number.
func dedupe(l []jsonvalue.Value) []jsonvalue.Value {
	return dedupeUntil(l, 0)
}

// dedupeUntil stops at stop distinct elements, or reads all of l for zero.
// A long list of repeats only needs storage for the distinct values.
func dedupeUntil(l []jsonvalue.Value, stop int) []jsonvalue.Value {
	size := min(len(l), 16)
	seen := make(map[string]bool, size)
	out := make([]jsonvalue.Value, 0, size)
	for _, e := range l {
		n, number := e.(jsonvalue.Number)
		number = number && len(n) <= maxTextBytes
		if number && seen["m"+string(n)] {
			continue
		}
		if k := repeatKey(e); !seen[k] {
			seen[k] = true
			if number {
				// Cache only the first spelling of each distinct number.
				seen["m"+string(n)] = true
			}
			out = append(out, e)
			if len(out) == stop {
				break
			}
		}
	}
	return out
}
