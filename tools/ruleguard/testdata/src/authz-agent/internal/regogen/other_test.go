package regogen

import (
	"crypto/sha256"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func upload() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func get() *http.Response { return &http.Response{StatusCode: http.StatusOK} }

func TestDiscarded(t *testing.T) {
	upload() // want `the response of upload is dropped`
	get()    // want `the response of get is dropped`
	if rec := upload(); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	_ = Record{State: "VALUE"}
}

// A test may hash, key, and compare the text it expects: no rule of
// textAsIdentity reports a test file.
func TestText(t *testing.T) {
	var tr tree
	var v any
	m := map[string]int{}
	h := fnv.New64()
	_ = sha256.Sum256([]byte(fmt.Sprint(v)))
	_ = sha256.Sum256([]byte(fmt.Sprintf("%v", v)))
	_, _ = h.Write([]byte(fmt.Sprint(v)))
	_, _ = fmt.Fprint(h, v)
	_, _ = h.Write([]byte(fmt.Sprintf("%v", v)))
	_, _ = fmt.Fprintf(h, "%v", v)
	_, _ = io.WriteString(h, tr.String())
	_ = map[string]int{tr.String(): 1}
	_ = sha256.Sum256([]byte(tr.Dump()))
	_, _ = h.Write([]byte(tr.String()))
	_ = m[tr.String()]
	_ = m[fmt.Sprint(v)]
	_ = m[fmt.Sprintf("%v", v)]
	_ = tr.Dump() == ""
	_ = fmt.Sprint(v) == ""
	_ = fmt.Sprintf("%v", v) == ""
}
