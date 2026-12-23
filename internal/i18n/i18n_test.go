// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"errors"
	"testing"
)

func TestNestedErrorsAreLocalized(t *testing.T) {
	cause := errors.New("connection refused")
	inner := Errorf("Schlüssel fehlt: %v", "key missing: %v", cause)
	text := Sprintf("Fehler bei %s: %v", "Error for %s: %v", "a.example", inner)

	if got := text.In("de"); got != "Fehler bei a.example: Schlüssel fehlt: connection refused" {
		t.Fatalf("de = %q", got)
	}
	if got := text.In("en"); got != "Error for a.example: key missing: connection refused" {
		t.Fatalf("en = %q", got)
	}
	if !errors.Is(inner, cause) {
		t.Fatal("cause is not unwrapped")
	}
	if got := (Text{DE: "alt"}).In("en"); got != "alt" {
		t.Fatalf("fallback = %q", got)
	}
}
