// SPDX-License-Identifier: Apache-2.0

// Package i18n carries messages in German and English through store, manager, and web UI.
package i18n

import (
	"fmt"
)

// Text is one message in both supported languages.
type Text struct {
	DE string
	EN string
}

// Same returns a Text that is identical in both languages.
func Same(s string) Text { return Text{DE: s, EN: s} }

// Sprintf formats both languages with the same arguments. Text and error arguments are localized.
func Sprintf(de, en string, args ...any) Text {
	return Text{
		DE: fmt.Sprintf(de, localize("de", args)...),
		EN: fmt.Sprintf(en, localize("en", args)...),
	}
}

// In returns the message for lang. Records written before 0.1.1 only have German text.
func (t Text) In(lang string) string {
	if lang == "en" && t.EN != "" {
		return t.EN
	}
	return t.DE
}

type textError struct {
	text Text
	err  error
}

func (e *textError) Error() string { return e.text.DE }
func (e *textError) Unwrap() error { return e.err }

// Errorf returns a bilingual error wrapping the last error argument. Use %v, not %w.
func Errorf(de, en string, args ...any) error {
	e := &textError{text: Sprintf(de, en, args...)}
	for _, a := range args {
		if err, ok := a.(error); ok {
			e.err = err
		}
	}
	return e
}

// ErrText returns both languages of err. Errors without translation are the same in both.
func ErrText(err error) Text {
	// Only the outermost error counts, otherwise context added around it would be lost.
	if e, ok := err.(*textError); ok {
		return e.text
	}
	return Same(err.Error())
}

func localize(lang string, args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case Text:
			out[i] = v.In(lang)
		case error:
			out[i] = ErrText(v).In(lang)
		default:
			out[i] = a
		}
	}
	return out
}
