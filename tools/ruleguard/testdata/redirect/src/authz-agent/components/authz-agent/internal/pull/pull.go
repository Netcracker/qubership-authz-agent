package pull

import (
	"net/http"
	"time"

	"authz-agent/internal/httpclient"
)

type Puller struct{ client *http.Client }

func New(timeout time.Duration) *Puller {
	return &Puller{client: &http.Client{Timeout: timeout}} // want `build the client with httpclient.New`
}

func (p *Puller) fetch(req *http.Request) (*http.Response, error) {
	return p.client.Do(req) // want `build the client with httpclient.New`
}

func (p *Puller) get(url string) (*http.Response, error) {
	return p.client.Get(url) // want `build the client with httpclient.New`
}

func fresh() *http.Client {
	return new(http.Client) // want `build the client with httpclient.New`
}

type holder struct{ c http.Client }

func zero(req *http.Request, h *holder) {
	var c http.Client               // want `build the client with httpclient.New`
	_, _ = httpclient.Do(&c, req)   // want `build the client with httpclient.New`
	_, _ = httpclient.Do(&h.c, req) // want `build the client with httpclient.New`
	_, _ = httpclient.Do(h.client(), req)
}

func (h *holder) client() *http.Client { return &h.c }
