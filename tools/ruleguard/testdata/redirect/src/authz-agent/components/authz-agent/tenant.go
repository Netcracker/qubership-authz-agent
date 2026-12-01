package main

import (
	"net/http"
	"time"
)

func newDefaultTenant() *http.Client {
	return &http.Client{Timeout: 10 * time.Second} // want `build the client with httpclient.New`
}

// A client handed to nc.http.send, whose CheckRedirect it replaced.
func pipClient(tr http.RoundTripper) *http.Client {
	return &http.Client{Transport: tr} // want `build the client with httpclient.New`
}

func defaults(url string) {
	_, _ = http.Get(url)               // want `build the client with httpclient.New`
	_, _ = http.DefaultClient.Get(url) // want `build the client with httpclient.New` `build the client with httpclient.New`
}
