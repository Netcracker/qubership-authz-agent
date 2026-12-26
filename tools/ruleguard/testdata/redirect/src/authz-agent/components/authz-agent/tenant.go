package main

import (
	"net/http"
	"time"
)

// A net/http.Client that carries a transport and a timeout is no request.
func pipClient(tr http.RoundTripper) *http.Client {
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func defaults(url string) {
	_, _ = http.Get(url)                           // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = http.Head(url)                          // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = http.Post(url, "application/json", nil) // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = http.PostForm(url, nil)                 // want `send with httpclient.Do through a client of httpclient.New`
	_, _ = http.DefaultClient.Get(url)             // want `send with httpclient.Do through a client of httpclient.New`
}
