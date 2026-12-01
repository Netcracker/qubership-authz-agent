package m2m

import "net/http"

func token(req *http.Request) (*http.Response, error) {
	return (&http.Client{}).Do(req)
}
