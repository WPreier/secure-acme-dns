// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/WPreier/secure-acme-dns/internal/identity"
	"github.com/WPreier/secure-acme-dns/internal/jsonstrict"
	"github.com/WPreier/secure-acme-dns/internal/protocol"
	"github.com/WPreier/secure-acme-dns/internal/store"
	"golang.org/x/sys/unix"
)

type peerUID struct{}

func peer(ctx context.Context, c net.Conn) context.Context {
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *unix.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || sockErr != nil || cred == nil {
		return ctx
	}
	return context.WithValue(ctx, peerUID{}, cred.Uid)
}

func Listen(path string) (*net.UnixListener, error) {
	if !store.PrivateDir(filepath.Dir(path)) {
		return nil, os.ErrPermission
	}
	if os.Getenv("LISTEN_FDS") != "" {
		if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
			return nil, os.ErrPermission
		}
		f := os.NewFile(3, "webhook")
		if f == nil {
			return nil, os.ErrInvalid
		}
		defer f.Close()
		return Adopt(path, f)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Adopt duplicates the supervisor's listening descriptor. Reopening a
// worker does not unlink or replace the socket clients are authorized for.
func Adopt(path string, f *os.File) (*net.UnixListener, error) {
	if f == nil || !store.PrivateDir(filepath.Dir(path)) {
		return nil, os.ErrPermission
	}
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	u, ok := l.(*net.UnixListener)
	fi, err := os.Lstat(path)
	if !ok || err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0660 ||
		fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		l.Addr().Network() != "unix" || l.Addr().String() != path {
		l.Close()
		return nil, os.ErrPermission
	}
	return u, nil
}

func (a *Agent) Server(info http.Handler) *http.Server {
	slots := make(chan struct{}, 16)
	server := protocol.Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reject := func(code int, reason string) { protocol.Write(w, code, protocol.Result{Error: reason}) }
		uid, ok := r.Context().Value(peerUID{}).(uint32)
		if !ok || uid != a.Profile.UID || !a.Current() {
			reject(403, "DENIED")
			return
		}
		if r.RequestURI != r.URL.Path {
			reject(400, "INVALID_REQUEST")
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			reject(429, "LIMIT")
			return
		}
		if r.Method == "GET" && r.ContentLength == 0 {
			if id, ok := strings.CutPrefix(r.URL.Path, "/v1/orders/"); ok && protocol.ValidID(id) {
				out, code := a.status(r.Context(), id)
				protocol.Write(w, code, out)
				return
			}
			if info != nil && strings.HasPrefix(r.URL.Path, "/v1/cra-") {
				info.ServeHTTP(w, r)
				return
			}
		}
		if r.Method != "POST" || r.URL.Path != "/v1/renew" {
			reject(404, "NOT_FOUND")
			return
		}
		if !protocol.JSONContent(r.Header) {
			reject(415, "CONTENT_TYPE")
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, protocol.MaxRequest))
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			reject(413, "TOO_LARGE")
			return
		}
		if err != nil {
			reject(400, "INVALID_REQUEST")
			return
		}
		var request protocol.Request
		err = jsonstrict.Decode(data, &request, protocol.MaxRequest)
		if err == jsonstrict.ErrUnknown {
			reject(400, "UNKNOWN_FIELD")
			return
		}
		if err != nil || !request.Valid() {
			reject(400, "INVALID_REQUEST")
			return
		}
		out, code := a.renew(r.Context(), request, identity.Fingerprint(data))
		protocol.Write(w, code, out)
	}))
	server.ConnContext = peer
	return server
}
