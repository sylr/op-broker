// Command opbd is the op-broker server. It joins the tailnet as its
// own node, identifies callers with Tailscale WhoIs, authorizes them against
// its configuration and resolves secrets with the local 1Password CLI.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/sylr/op-broker/internal/config"
	"github.com/sylr/op-broker/internal/opcli"
	"github.com/sylr/op-broker/internal/policy"
	"github.com/sylr/op-broker/internal/server"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		if err := agentMain(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "opbd agent:", err)
			os.Exit(1)
		}
		return
	}

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage:\n  opbd [flags]\n  opbd agent install|uninstall [flags]\n\nFlags:\n")
		flag.PrintDefaults()
	}
	configPath := flag.String("config", config.DefaultPath(), "configuration file")
	verbose := flag.Bool("verbose", false, "log tsnet internals")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("opbd %s (commit %s, built %s)\n", version, commit, date)
		return
	}

	if err := run(*configPath, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "opbd:", err)
		os.Exit(1)
	}
}

func run(configPath string, verbose bool) error {
	cfg, pol, err := config.Load(configPath)
	if err != nil {
		return err
	}

	out, err := openLog(cfg.LogFile)
	if err != nil {
		return err
	}
	defer out.Close()
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level}))

	// Register SIGHUP before anything that can block (first tsnet login), so
	// that a reload or log rotation signal never kills the process.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(cfg.StateDir, 0o700); err != nil {
		return err
	}

	ts := &tsnet.Server{
		Hostname: cfg.Hostname,
		Dir:      cfg.StateDir,
	}
	ts.UserLogf, ts.Logf = tsnetLogs(logger, os.Stderr, cfg, verbose, openTTY)
	defer ts.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	status, err := ts.Up(ctx)
	if err != nil {
		return fmt.Errorf("starting tsnet: %w", err)
	}
	lc, err := ts.LocalClient()
	if err != nil {
		return err
	}
	ln, err := ts.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	hosts := []string{cfg.Hostname}
	if status.Self != nil {
		dnsName := strings.TrimSuffix(status.Self.DNSName, ".")
		hosts = append(hosts, dnsName)
		if status.Self.Tags != nil && status.Self.Tags.Len() > 0 {
			logger.Warn("this node is tagged; clients expect the broker to be an untagged node of its owner unless they set OPB_BROKER",
				slog.Any("tags", status.Self.Tags.AsSlice()))
		}
		if !strings.HasPrefix(dnsName, cfg.Hostname+".") {
			logger.Warn("tailnet name differs from the configured hostname (name collision?); clients must use the actual name",
				slog.String("hostname", cfg.Hostname), slog.String("dns_name", dnsName))
		}
	}
	for _, ip := range status.TailscaleIPs {
		hosts = append(hosts, ip.String())
	}

	if nodes := cfg.PrivateNodes; nodes != nil {
		tc, err := privateTLS(nodes.ServerName, status, lc.GetCertificate)
		if err != nil {
			ln.Close()
			return err
		}
		ln = tls.NewListener(ln, tc)
		hosts = []string{nodes.ServerName}
	}
	srv := server.New(server.Config{
		WhoIs:          tsWhoIs{lc},
		Policy:         pol,
		Runner:         opcli.NewExec(cfg.Op.Path, cfg.Op.Timeout),
		Accounts:       cfg.Op.Accounts,
		DefaultAccount: cfg.Op.DefaultAccount,
		Logger:         logger,
		Hosts:          hosts,
		RequestTimeout: cfg.RequestTimeout,
	})
	// Cancelled when shutdown gives up, so in-flight op calls are killed.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	httpSrv := &http.Server{
		Handler:           srv,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      cfg.RequestTimeout + 10*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	// SIGHUP reloads the rules and reopens the log file (for rotation).
	// Other configuration changes, accounts included, require a restart.
	go func() {
		for range hup {
			if err := out.Reopen(); err != nil {
				logger.Error("reopening log", slog.String("error", err.Error()))
			}
			newPol, err := reloadPolicy(configPath, cfg)
			if err != nil {
				logger.Error("reloading config, keeping previous rules", slog.String("error", err.Error()))
				continue
			}
			srv.SetPolicy(newPol)
			logger.Info("config reloaded")
		}
	}()

	errc := make(chan error, 1)
	go func() { errc <- httpSrv.Serve(ln) }()
	logger.Info("listening", slog.String("version", version), slog.Any("hosts", hosts), slog.String("addr", cfg.Listen),
		slog.Any("accounts", cfg.Op.Accounts), slog.String("default_account", cfg.Op.DefaultAccount))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		cancelBase()
		httpSrv.Close()
		return err
	}
	return nil
}

// Use this node's LocalAPI directly so WhoIs sees the original caller.
// Acquire the first certificate outside the HTTP server's handshake timeout.
func privateTLS(name string, status *ipnstate.Status, get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*tls.Config, error) {
	if status.Self == nil || strings.TrimSuffix(status.Self.DNSName, ".") != name || !slices.Contains(status.CertDomains, name) {
		return nil, errors.New("private_nodes.server_name must be this node's MagicDNS name with tailnet HTTPS enabled")
	}
	if _, err := get(&tls.ClientHelloInfo{ServerName: name}); err != nil {
		return nil, fmt.Errorf("obtaining Tailscale certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != name {
			return nil, errors.New("unexpected TLS server name")
		}
		return get(hello)
	}}, nil
}

// reloadPolicy loads the rules of the configuration at path. They are
// compiled against the accounts of that file, which must therefore be those
// running: accounts only change on restart.
func reloadPolicy(path string, running *config.Config) (*policy.Policy, error) {
	cfg, pol, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(cfg.Op.Accounts, running.Op.Accounts) || cfg.Op.DefaultAccount != running.Op.DefaultAccount {
		return nil, errors.New("op accounts changed: restart opbd to apply them")
	}
	if (cfg.PrivateNodes == nil) != (running.PrivateNodes == nil) ||
		cfg.PrivateNodes != nil && (cfg.PrivateNodes.ServerName != running.PrivateNodes.ServerName ||
			cfg.Listen != running.Listen || cfg.Hostname != running.Hostname || cfg.StateDir != running.StateDir) {
		return nil, errors.New("private listener changed: restart opbd")
	}
	return pol, nil
}

// userLogf returns the tsnet UserLogf. Its messages, including the login
// URL of the first start, go to the audit log and, when that log is a file,
// to stderr too: the operator running opbd by hand must see them.
func userLogf(logger *slog.Logger, stderr io.Writer, toStderr bool) func(string, ...any) {
	return func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		logger.Info(msg, slog.String("component", "tsnet"))
		if toStderr {
			fmt.Fprintln(stderr, "opbd:", msg)
		}
	}
}

// tsnetLogs returns tsnet's UserLogf, which prints the login URL when no
// TS_AUTHKEY is set, and its backend Logf, enabled by -verbose. In private
// mode the backend log stays off: it also carries the login URL ("AuthURL
// is …" in controlclient), which must stay out of the audit log.
func tsnetLogs(logger *slog.Logger, stderr io.Writer, cfg *config.Config, verbose bool, tty func() (io.WriteCloser, error)) (user, backend func(string, ...any)) {
	backend = func(string, ...any) {}
	if cfg.PrivateNodes != nil {
		return privateUserLogf(logger, stderr, func() bool { return separateFrom(stderr, cfg.LogFile) }, tty), backend
	}
	if verbose {
		backend = func(format string, args ...any) {
			logger.Debug(fmt.Sprintf(format, args...), slog.String("component", "tsnet"))
		}
	}
	return userLogf(logger, stderr, cfg.LogFile != ""), backend
}

// privateUserLogf keeps tsnet's user messages, which carry the login URL, out
// of the audit log. They go to the controlling terminal or, without one (as
// under the LaunchAgent), to stderr when stderr is not the audit log. When it
// is, the audit log only records, once, that a login is waiting.
// stderrIsPrivate is asked at each message, so a rotated or redirected log
// is seen as it is then.
func privateUserLogf(logger *slog.Logger, stderr io.Writer, stderrIsPrivate func() bool, tty func() (io.WriteCloser, error)) func(string, ...any) {
	var once sync.Once
	return func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if tty, err := tty(); err == nil {
			defer tty.Close()
			fmt.Fprintln(tty, "opbd:", msg)
			return
		}
		if stderrIsPrivate() {
			fmt.Fprintln(stderr, "opbd:", msg)
			return
		}
		once.Do(func() {
			logger.Warn("tsnet messages withheld from the audit log; set log_file or run opbd from a terminal to see the tailnet login URL",
				slog.String("component", "tsnet"))
		})
	}
}

// separateFrom reports whether stderr is known not to be the audit log file.
// A log_file alone is not enough: stderr can be redirected into that same
// file. An unset log_file means the audit log is stderr. A stderr that is not
// a file is kept apart (tests); one that cannot be inspected is not.
func separateFrom(stderr io.Writer, logFile string) bool {
	if logFile == "" {
		return false
	}
	f, ok := stderr.(interface{ Stat() (os.FileInfo, error) })
	if !ok {
		return true
	}
	errInfo, err := f.Stat()
	if err != nil {
		return false
	}
	logInfo, err := os.Stat(logFile)
	return err == nil && !os.SameFile(errInfo, logInfo)
}

func openTTY() (io.WriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_WRONLY, 0)
}

// tsWhoIs adapts the tsnet local client to server.WhoIser.
type tsWhoIs struct {
	lc *local.Client
}

func (w tsWhoIs) WhoIs(ctx context.Context, remoteAddr string) (policy.Identity, error) {
	res, err := w.lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return policy.Identity{}, err
	}
	if res.Node == nil {
		return policy.Identity{}, errors.New("whois: no node")
	}
	id := policy.Identity{
		StableID: string(res.Node.StableID),
		Expired:  res.Node.Expired || (!res.Node.KeyExpiry.IsZero() && !res.Node.KeyExpiry.After(time.Now())),
		NodeName: res.Node.ComputedName,
		Tags:     res.Node.Tags,
	}
	if res.UserProfile != nil {
		id.LoginName = res.UserProfile.LoginName
	}
	return id, nil
}

// logFile is an audit log destination that can be reopened after rotation.
type logFile struct {
	mu   sync.Mutex
	path string
	w    io.WriteCloser
}

func openLog(path string) (*logFile, error) {
	l := &logFile{path: path}
	if path == "" {
		l.w = nopCloser{os.Stderr}
		return l, nil
	}
	return l, l.Reopen()
}

func (l *logFile) Reopen() error {
	if l.path == "" {
		return nil
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w != nil {
		l.w.Close()
	}
	l.w = f
	return nil
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Close()
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
