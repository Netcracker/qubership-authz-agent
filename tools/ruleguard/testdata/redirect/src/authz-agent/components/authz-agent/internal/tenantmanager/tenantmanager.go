package tenantmanager

import "net/http"

func Lookup(client *http.Client, req *http.Request) (*http.Response, error) {
	return client.Do(req) // want `send with httpclient.Do through a client of httpclient.New`
}
