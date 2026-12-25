package tenant

import "net/http"

func translate(client *http.Client, req *http.Request) (*http.Response, error) {
	return client.Do(req) // want `send with httpclient.Do through a client of httpclient.New`
}
