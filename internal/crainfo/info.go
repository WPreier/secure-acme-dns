// SPDX-License-Identifier: Apache-2.0

// Package crainfo exposes a fixed allowlist of local build facts. It has no
// access to the lab directory, orders, network clients or process environment.
package crainfo

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	project "github.com/WPreier/secure-acme-dns"
	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
)

func document(name string) []byte {
	// All filenames are build-time requirements in assets.go.
	b, _ := project.Documents.ReadFile(name)
	return b
}

var (
	Version = strings.TrimSpace(string(document("LAB_VERSION")))
	sbom    = document("sbom/cyclonedx-1.6.json")
	vex     = document("sbom/openvex-0.2.json")
)

func executableHash() string {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unknown"
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func status(component string) []byte {
	build := map[string]any{
		"name": "secure-acme-dns", "component": component, "version": Version, "license": "Apache-2.0",
		"binary_sha256": executableHash(), "go_toolchain": runtime.Version(), "git_commit": "unknown",
	}
	var libs []map[string]string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				build["git_commit"] = s.Value
			case "vcs.modified":
				build["modified"] = s.Value == "true"
			case "CGO_ENABLED":
				build["cgo_enabled"] = s.Value == "1"
			}
		}
		for _, d := range info.Deps {
			if d.Path == "golang.org/x/sys" && d.Replace == nil {
				libs = append(libs, map[string]string{"name": d.Path, "version": d.Version, "license": "BSD-3-Clause", "go_sum": d.Sum})
			}
		}
	}
	data, _ := json.Marshal(map[string]any{
		"schema_version": 1, "product": build, "third_party_libraries": libs,
		"support": map[string]string{"support_until": "not_declared", "update_status": "unknown", "update_check_mode": "none"},
		"security": map[string]any{"mtls_min_version": "TLS1.3", "pqc_kex_group": "X25519MLKEM768",
			"strict_json_contract": true, "vulnerability_status": "unknown", "security_policy_ref": "SECURITY.md"},
		"sbom":            map[string]string{"format": "CycloneDX", "spec_version": "1.6", "sha256": identity.Fingerprint(sbom)},
		"vex":             map[string]string{"format": "OpenVEX", "spec_version": "0.2.0", "scope": "static_lab_only", "sha256": identity.Fingerprint(vex)},
		"conformity_seal": map[string]any{"ce_marking_status": "pre_release_lab", "seal_verified": false},
	}, json.Deterministic(true))
	return data
}

func Command(args []string) ([]byte, bool) {
	switch strings.Join(args, " ") {
	case "version":
		return []byte(Version + "\n"), true
	case "cra-info":
		return fmt.Appendf(nil, "secure-acme-dns %s · Labor · Apache-2.0 · %s\n"+
			"Nur Pebble. Keine Freigabe, CE-Erklärung, Siegel oder Supportzusage.\n"+
			"Update- und Sicherheitsstand unbekannt. Statisches VEX: SAD-LAB-001 (kein Rückrollschutz).\n"+
			"Details: cra-info --json, sbom, licenses, vex und SECURITY.md.\n", Version, runtime.Version()), true
	case "cra-info --json":
		return append(status("secure-acme-cli"), '\n'), true
	case "sbom":
		return sbom, true
	case "vex":
		return vex, true
	case "licenses":
		return append(document("NOTICE"), document("LICENSE")...), true
	}
	return nil, false
}

// Handler is mounted behind the same SO_PEERCRED and profile checks as
// status. There is no endpoint for uploading documents or changing metadata.
func Handler() http.Handler {
	info := status("secure-acme-lab")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		contentType := "application/json; charset=utf-8"
		switch r.URL.Path {
		case "/v1/cra-status":
			body = info
		case "/v1/cra-sbom":
			body = sbom
			contentType = "application/vnd.cyclonedx+json"
		case "/v1/cra-vex":
			body = vex
		default:
			protocol.Write(w, 404, protocol.Result{Error: "NOT_FOUND"})
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(body)
	})
}
