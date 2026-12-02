package httpclient

import "net/http"

func New() *http.Client {
	c := &http.Client{}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	return c
}

func Do(c *http.Client, req *http.Request) (*http.Response, error) {
	return c.Do(req)
}
