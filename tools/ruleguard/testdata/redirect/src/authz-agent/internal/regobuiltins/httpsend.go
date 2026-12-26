package regobuiltins

import "net/http"

func do(base *http.Client, hr *http.Request) (*http.Response, error) {
	hc := http.Client{}
	if base != nil {
		hc = *base
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	return hc.Do(hr) // want `send with httpclient.Do through a client of httpclient.New`
}

// Client is a type of another package that has a Do method.
type Client struct{}

func (Client) Do(*http.Request) error { return nil }

func (Client) Get(string) error { return nil }

func other(c Client, r *http.Request) error {
	_ = Client{}
	_ = c.Get(r.URL.String())
	return c.Do(r)
}

// HTTP carries the transport and the timeout of nc.http.send's calls.
type HTTP struct{ Client *http.Client }

func bypass(h *HTTP, r *http.Request) (*http.Response, error) {
	return h.Client.Do(r) // want `send with httpclient.Do through a client of httpclient.New`
}

func carrier(h *HTTP) (http.RoundTripper, bool) {
	return h.Client.Transport, h.Client.Timeout > 0
}
