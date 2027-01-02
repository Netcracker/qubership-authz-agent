package httpclient

import "net/http"

type Client struct{ c *http.Client }

func New() *Client {
	c := &http.Client{}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	return &Client{c}
}

func Do(c *Client, req *http.Request) (*http.Response, error) {
	return c.c.Do(req)
}
