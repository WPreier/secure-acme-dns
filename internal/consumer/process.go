// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/WPreier/secure-acme-dns/internal/policy"
	"github.com/WPreier/secure-acme-dns/internal/store"
)

const Address = "127.0.0.1:18443"

type process struct {
	dir, executable string
	args, test, env []string
	p               policy.Profile
	roots           *x509.CertPool
	cmd             *exec.Cmd
	done            chan struct{}
}

var safePath = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]+$`)

// Arguments, bind addresses and configuration are fixture constants. No
// hooks, systemctl, shell, inherited service configuration or PID files.
func newProcess(dir string, p policy.Profile, roots *x509.CertPool) (*process, error) {
	name := p.Consumer
	if name == "apache" {
		name = "apache2"
	}
	binary, err := exec.LookPath(name)
	if err != nil || !safePath.MatchString(binary) || !safePath.MatchString(dir) || os.Geteuid() == 0 {
		return nil, policy.ErrPolicy
	}
	proc := &process{dir: dir, p: p, roots: roots, executable: binary, env: []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}}
	file := filepath.Join(dir, "lab.conf")
	var conf string
	switch p.Consumer {
	case "nginx":
		proc.args = []string{"-e", "stderr", "-p", dir + "/", "-c", file}
		proc.test = []string{"-t"}
		conf = fmt.Sprintf(`daemon off;
worker_processes 1;
pid nginx.pid;
error_log stderr;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path body;
  proxy_temp_path proxy;
  fastcgi_temp_path fastcgi;
  scgi_temp_path scgi;
  uwsgi_temp_path uwsgi;
  server {
    listen %s ssl;
    server_name %s;
    ssl_certificate live/fullchain.pem;
    ssl_certificate_key live/privkey.pem;
    ssl_protocols TLSv1.3;
    return 204;
  }
}
`, Address, p.DNSName())
	case "apache":
		proc.args = []string{"-d", dir, "-f", file, "-DFOREGROUND"}
		proc.test = []string{"-t"}
		modules := filepath.Join(filepath.Dir(binary), "../lib/apache2/modules")
		// Also allow a distro package extracted into a private test prefix.
		if lib := os.Getenv("LD_LIBRARY_PATH"); filepath.Dir(binary) != "/usr/sbin" && safePath.MatchString(lib) {
			proc.env = append(proc.env, "LD_LIBRARY_PATH="+lib)
		}
		conf = fmt.Sprintf(`ServerRoot "%[1]s"
DefaultRuntimeDir "%[1]s"
PidFile apache.pid
ErrorLog /dev/stderr
ServerName %[2]s
Listen %[3]s https
LoadModule mpm_event_module "%[4]s/mod_mpm_event.so"
LoadModule authz_core_module "%[4]s/mod_authz_core.so"
LoadModule socache_shmcb_module "%[4]s/mod_socache_shmcb.so"
LoadModule ssl_module "%[4]s/mod_ssl.so"
User #%[5]d
Group #%[6]d
StartServers 1
ServerLimit 2
ThreadsPerChild 8
MaxRequestWorkers 16
MinSpareThreads 1
MaxSpareThreads 10
DocumentRoot "%[1]s"
<Directory />
  Require all denied
</Directory>
SSLEngine on
SSLProtocol -all +TLSv1.3
SSLCertificateFile live/fullchain.pem
SSLCertificateKeyFile live/privkey.pem
`, dir, p.DNSName(), Address, modules, os.Geteuid(), os.Getegid())
	case "sedat":
		state := filepath.Join(dir, "state")
		if !store.PrivateDir(state) {
			if err := os.Mkdir(state, 0700); err != nil {
				return nil, err
			}
		}
		proc.args = []string{"--config", file}
		proc.test = []string{"--validate"}
		conf = fmt.Sprintf(`schema_version = 1
[server]
listen = "127.0.0.1:18080"
listen_tls = "%[1]s"
http_redirect_listen = "127.0.0.1:18081"
state_dir = "%[2]s/state"
admin_socket = "%[2]s/state/admin.sock"
admin_token = ""
admin_token_file = ""
[tls]
enabled = true
cert_path = "%[2]s/live/fullchain.pem"
key_path = "%[2]s/live/privkey.pem"
[acme]
enabled = false
[[routes.hosts]]
host = "%[3]s"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:1"
[hardening]
landlock = "auto"
seccomp = "auto"
`, Address, dir, p.DNSName())
	default:
		return nil, policy.ErrPolicy
	}
	if err := store.Atomic(file, []byte(conf)); err != nil {
		return nil, err
	}
	return proc, nil
}

func (p *process) command(ctx context.Context, extra ...string) *exec.Cmd {
	args := append([]string{}, p.args...)
	cmd := exec.CommandContext(ctx, p.executable, append(args, extra...)...)
	cmd.Dir, cmd.Env = p.dir, p.env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	return cmd
}

func (p *process) close() {
	if p.cmd == nil {
		return
	}
	// This is exclusively the foreground child we created in this lab.
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
	p.cmd = nil
}

func (p *process) apply(ctx context.Context, want tls.Certificate) error {
	check, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if p.command(check, p.test...).Run() != nil {
		return ErrActivation
	}
	if p.cmd == nil {
		cmd := p.command(context.Background())
		if err := cmd.Start(); err != nil {
			return ErrActivation
		}
		done := make(chan struct{})
		p.cmd, p.done = cmd, done
		go func() { cmd.Wait(); close(done) }()
	} else {
		var err error
		switch p.p.Consumer {
		case "nginx":
			err = p.cmd.Process.Signal(syscall.SIGHUP)
		case "apache":
			err = p.cmd.Process.Signal(syscall.SIGUSR1)
		case "sedat":
			err = p.admin(ctx, "reload")
		}
		if err != nil {
			return ErrActivation
		}
	}
	ctx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
	defer cancelProbe()
	for {
		if p.healthy(ctx, want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrActivation
		case <-p.done:
			return ErrActivation
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (p *process) healthy(ctx context.Context, want tls.Certificate) bool {
	return p.cmd != nil && p.probe(ctx, want) == nil && (p.p.Consumer != "sedat" || p.admin(ctx, "ready") == nil)
}

func (p *process) admin(ctx context.Context, command string) error {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", filepath.Join(p.dir, "state", "admin.sock"))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 2048)).ReadString('\n')
	if err == nil && (command == "ready" && line == "OK ready\n" ||
		command == "reload" && strings.HasPrefix(line, "OK reload ") && strings.Contains(line, " tls=swapped") &&
			!strings.Contains(line, "restart_required")) {
		return nil
	}
	return ErrActivation
}

func (p *process) probe(ctx context.Context, want tls.Certificate) error {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: p.p.DNSName(), RootCAs: p.roots,
	}}
	conn, err := d.DialContext(ctx, "tcp4", Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if state.DidResume || len(state.PeerCertificates) != len(want.Certificate) {
		return ErrActivation
	}
	for i, cert := range state.PeerCertificates {
		if !bytes.Equal(cert.Raw, want.Certificate[i]) {
			return ErrActivation
		}
	}
	return nil
}
