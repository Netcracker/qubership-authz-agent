package authn

import "net/http"

func resolve(req *http.Request) (*http.Response, error) {
	return (&http.Client{}).Do(req) // want `send with httpclient.Do through a client of httpclient.New`
}
