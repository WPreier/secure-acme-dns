// SPDX-License-Identifier: Apache-2.0

package jsonstrict_test

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
)

const good = `{"protocol_version":1,"profile_id":"web-nginx","order_id":"7f3c9b2e-4a1d-4e8b-9c2a-1d5f8e3a6b4c","requested_at":"2026-12-16T21:41:00Z"}`

func TestStrict(t *testing.T) {
	for _, bad := range []string{
		"", "null", "[]", good + good, good + " x",
		`{"a":1,"a":1}`, `{"a":1,"\u0061":1}`, `{"n":[{"x":false,"x":true}]}`,
		`{"n":null}`, `{"n":"\u0000"}`, `{"n":"\u007f"}`, `{"n":"\u009f"}`, `{"n":"\ude00"}`, "{\"n\":\"\xff\"}",
		`{"n":[[[[[[[[]]]]]]]]}`,
	} {
		if jsonstrict.Decode([]byte(bad), new(map[string]any), 4096) == nil {
			t.Errorf("accepted invalid document %q", bad)
		}
	}
	if jsonstrict.Decode([]byte(`{"n":[[[[[[[]]]]]]]}`), new(map[string]any), 4096) != nil {
		t.Fatal("eight levels rejected")
	}
	for from, to := range map[string]string{
		`"profile_id"`: `"Profile_id"`, `:1,`: `:1.0,`, "T21:": "T1:",
		`Z"`: `+00:00"`, "-4e8b": "-5e8b", "web-nginx": "Web-Nginx",
		`"order_id"`: `"domain":"other.test","order_id"`,
	} {
		var req protocol.Request
		if jsonstrict.Decode([]byte(strings.Replace(good, from, to, 1)), &req, 4096) == nil && req.Valid() {
			t.Errorf("accepted %q", to)
		}
	}
	data := append([]byte(good), bytes.Repeat([]byte{' '}, 4096-len(good))...)
	var req protocol.Request
	if jsonstrict.Decode(data, &req, 4096) != nil || !req.Valid() ||
		jsonstrict.Read(bytes.NewReader(append(data, ' ')), &req, 4096) != jsonstrict.ErrSize {
		t.Fatal("wrong size boundary")
	}
}

func FuzzRequest(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(`{"id":1,"id":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var req protocol.Request
		if jsonstrict.Decode(data, &req, 4096) != nil || !req.Valid() {
			return
		}
		out, err := json.Marshal(req)
		var decoded protocol.Request
		if err != nil || jsonstrict.Decode(out, &decoded, 4096) != nil || decoded != req {
			t.Fatal("request did not roundtrip")
		}
	})
}
