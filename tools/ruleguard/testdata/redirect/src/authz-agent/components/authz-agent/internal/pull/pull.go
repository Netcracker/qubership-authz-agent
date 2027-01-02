package pull

import (
	"net/http"
	"time"

	"authz-agent/internal/httpclient"
)

type Puller struct{ client *http.Client }

// A net/http.Client that carries a timeout is no request.
func New(timeout time.Duration) *Puller {
	return &Puller{client: &http.Client{Timeout: timeout}}
}

func (p *Puller) fetch(req *http.Request) (*http.Response, error) {
	return p.client.Do(req) // want `send with httpclient.Do through a client of httpclient.New`
}

func (p *Puller) get(url string) (*http.Response, error) {
	return p.client.Get(url) // want `send with httpclient.Do through a client of httpclient.New`
}

func (p *Puller) head(url string) (*http.Response, error) {
	return p.client.Head(url) // want `send with httpclient.Do through a client of httpclient.New`
}

func zero(req *http.Request) {
	var c http.Client
	_ = new(http.Client)
	_, _ = c.Post("http://g/x", "application/json", nil) // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = c.PostForm("http://g/x", nil)                 // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = httpclient.Do(httpclient.New(), req)
}

func values(req *http.Request) {
	do := http.DefaultClient.Do // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = do(req)
	get := http.Get // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = get("http://g/x")
	_, _ = (*http.Client).Do(http.DefaultClient, req) // want `send with httpclient.Do through a client of httpclient.New`
}
