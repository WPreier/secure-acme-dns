// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/store"
)

const Socket = "webhook.sock"

// Client never dials a TCP endpoint, honors a proxy or follows redirects.
// Check the server's kernel identity too, before sending a request body.
func Client(path string) (*http.Client, error) {
	info, err := os.Lstat(path)
	if err != nil || !store.PrivateDir(filepath.Dir(path)) || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 {
		return nil, os.ErrPermission
	}
	return &http.Client{
		Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
				if err != nil {
					return nil, err
				}
				uid, ok := peer(ctx, conn).Value(peerUID{}).(uint32)
				if !ok || uid != uint32(os.Geteuid()) {
					conn.Close()
					return nil, os.ErrPermission
				}
				return conn, nil
			},
		},
	}, nil
}
