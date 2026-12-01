package authn

import "net/http"

func discovery(req *http.Request) (*http.Response, error) {
	client := &http.Client{}
	return client.Do(req)
}
