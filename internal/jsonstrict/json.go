// SPDX-License-Identifier: Apache-2.0

// Package jsonstrict defines the JSON boundary shared by the lab services.
package jsonstrict

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"strings"
)

var (
	ErrInvalid = errors.New("invalid JSON")
	ErrUnknown = errors.New("unknown field")
	ErrSize    = errors.New("size limit exceeded")
)

// Decode rejects null, duplicate (including escaped) names, invalid Unicode,
// case variants, unknown fields, trailing values and non-object roots. The
// token pass bounds nesting before mapping data into application structures.
func Decode(data []byte, dest any, limit int) error {
	if len(data) > limit {
		return ErrSize
	}
	d := jsontext.NewDecoder(bytes.NewReader(data))
	if d.PeekKind() != '{' {
		return ErrInvalid
	}
	for {
		t, err := d.ReadToken()
		if err != nil || d.StackDepth() > 8 || t.Kind() == 'n' {
			return ErrInvalid
		}
		if t.Kind() == '"' && strings.IndexFunc(t.String(), func(r rune) bool { return r < ' ' }) >= 0 {
			return ErrInvalid
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return ErrInvalid
	}
	err := json.Unmarshal(data, dest, json.RejectUnknownMembers(true))
	if errors.Is(err, json.ErrUnknownName) {
		return ErrUnknown
	}
	if err != nil {
		return ErrInvalid
	}
	return nil
}

func Read(r io.Reader, dest any, limit int) error {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return ErrInvalid
	}
	return Decode(data, dest, limit)
}
