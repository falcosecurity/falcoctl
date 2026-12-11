// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Falco Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package test

import (
	"io"
	"net/http"
	"sync/atomic"
)

// BodyCounter is an http.RoundTripper that counts the response bodies it
// returns and not yet closed. Over HTTP/1.1 an unread, unclosed body keeps
// its connection checked out, so a caller that drops one leaks a connection.
type BodyCounter struct {
	// Next sends the requests. Nil means http.DefaultTransport.
	Next http.RoundTripper

	unclosed atomic.Int64
}

// Client returns an HTTP client whose responses are counted.
func (c *BodyCounter) Client() *http.Client {
	return &http.Client{Transport: c}
}

// Unclosed is the number of response bodies not yet closed.
func (c *BodyCounter) Unclosed() int64 {
	return c.unclosed.Load()
}

// RoundTrip implements http.RoundTripper.
func (c *BodyCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	next := c.Next
	if next == nil {
		next = http.DefaultTransport
	}
	resp, err := next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	c.unclosed.Add(1)
	resp.Body = &countedBody{ReadCloser: resp.Body, counter: c}
	return resp, nil
}

type countedBody struct {
	io.ReadCloser
	counter *BodyCounter
	closed  atomic.Bool
}

func (b *countedBody) Close() error {
	if b.closed.CompareAndSwap(false, true) {
		b.counter.unclosed.Add(-1)
	}
	return b.ReadCloser.Close()
}
