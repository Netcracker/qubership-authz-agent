package authn

import "net/http"

func newRealmResolver() *http.Client {
	return &http.Client{} // want `build the client with httpclient.New`
}
