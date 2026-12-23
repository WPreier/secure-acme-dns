// SPDX-License-Identifier: Apache-2.0

// Package secureacmedns exposes the release version from the VERSION file.
package secureacmedns

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var versionFile string

// Version returns the release version stored in the VERSION file.
func Version() string { return strings.TrimSpace(versionFile) }
