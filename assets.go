// SPDX-License-Identifier: Apache-2.0

// Package secureacmedns embeds the reviewed, immutable lab documents.
package secureacmedns

import "embed"

//go:embed LAB_VERSION LICENSE NOTICE SECURITY.md sbom/cyclonedx-1.6.json sbom/openvex-0.2.json
var Documents embed.FS
