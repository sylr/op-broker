package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/ipn/ipnstate"

	"github.com/sylr/op-broker/internal/config"
)

func TestUserLogf(t *testing.T) {
	const url = "https://login.tailscale.com/a/0123456789"
	for _, toStderr := range []bool{true, false} {
		var log, stderr bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&log, nil))
		userLogf(logger, &stderr, toStderr)("To start this tsnet server, go to: %s", url)

		if !strings.Contains(log.String(), url) {
			t.Errorf("toStderr=%v: audit log lacks the URL: %s", toStderr, log.String())
		}
		if got := strings.Contains(stderr.String(), url); got != toStderr {
			t.Errorf("toStderr=%v: URL on stderr = %v: %q", toStderr, got, stderr.String())
		}
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestPrivateUserLogf(t *testing.T) {
	const url = "https://login.tailscale.com/a/0123456789"
	noTTY := func() (io.WriteCloser, error) { return nil, os.ErrNotExist }
	for _, tc := range []struct {
		name            string
		tty             bool
		stderrIsPrivate bool
		wantTTY         bool
		wantStderr      bool
	}{
		{name: "terminal", tty: true, stderrIsPrivate: true, wantTTY: true},
		{name: "no terminal, separate stderr", stderrIsPrivate: true, wantStderr: true},
		{name: "no terminal, stderr is the audit log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log, stderr, term bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&log, nil))
			open := noTTY
			if tc.tty {
				open = func() (io.WriteCloser, error) { return nopWriteCloser{&term}, nil }
			}
			logf := privateUserLogf(logger, &stderr, func() bool { return tc.stderrIsPrivate }, open)
			logf("To start this tsnet server, go to: %s", url)
			logf("To start this tsnet server, go to: %s", url)

			if strings.Contains(log.String(), url) {
				t.Errorf("audit log has the URL: %s", log.String())
			}
			if got := strings.Contains(term.String(), url); got != tc.wantTTY {
				t.Errorf("URL on terminal = %v: %q", got, term.String())
			}
			if got := strings.Contains(stderr.String(), url); got != tc.wantStderr {
				t.Errorf("URL on stderr = %v: %q", got, stderr.String())
			}
			wantWarn := !tc.wantTTY && !tc.wantStderr
			if got := strings.Count(log.String(), "login URL"); got != map[bool]int{true: 1}[wantWarn] {
				t.Errorf("withheld warnings = %d, want once only when the URL went nowhere: %s", got, log.String())
			}
		})
	}
}

func TestSeparateFrom(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.log")
	other := filepath.Join(dir, "stderr.log")
	for _, p := range []string{audit, other} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open := func(p string) *os.File {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	closed := open(other)
	closed.Close()
	for _, tc := range []struct {
		name    string
		stderr  io.Writer
		logFile string
		want    bool
	}{
		{name: "separate files", stderr: open(other), logFile: audit, want: true},
		{name: "stderr redirected into the audit log", stderr: open(audit), logFile: audit},
		{name: "audit log is stderr", stderr: open(other)},
		{name: "stderr cannot be inspected", stderr: closed, logFile: audit},
		{name: "audit log missing", stderr: open(other), logFile: filepath.Join(dir, "gone.log")},
	} {
		if got := separateFrom(tc.stderr, tc.logFile); got != tc.want {
			t.Errorf("%s: separateFrom = %v, want %v", tc.name, got, tc.want)
		}
	}

	// End to end: with stderr aliasing the audit log, the URL stays out of it.
	const url = "https://login.tailscale.com/a/0123456789"
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	noTTY := func() (io.WriteCloser, error) { return nil, os.ErrNotExist }
	cfg := &config.Config{LogFile: audit, PrivateNodes: &config.PrivateNodes{ServerName: "op-broker.example.ts.net"}}
	user, _ := tsnetLogs(logger, open(audit), cfg, false, noTTY)
	user("To start this tsnet server, go to: %s", url)
	if b, err := os.ReadFile(audit); err != nil || strings.Contains(string(b), url) {
		t.Fatalf("audit log has the URL (err %v): %q", err, b)
	}
}

func TestTSNetLogsVerbose(t *testing.T) {
	const url = "https://login.tailscale.com/a/0123456789"
	noTTY := func() (io.WriteCloser, error) { return nil, os.ErrNotExist }
	for _, tc := range []struct {
		name    string
		private *config.PrivateNodes
		want    bool
	}{
		{name: "ordinary", want: true},
		{name: "private", private: &config.PrivateNodes{ServerName: "op-broker.example.ts.net"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log, stderr bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
			_, backend := tsnetLogs(logger, &stderr, &config.Config{PrivateNodes: tc.private}, true, noTTY)
			backend("AuthURL is %v", url)
			if got := strings.Contains(log.String(), url); got != tc.want {
				t.Errorf("-verbose backend log has the URL = %v, want %v: %s", got, tc.want, log.String())
			}
		})
	}
}

func TestReloadPolicy(t *testing.T) {
	const doc = `
op:
  accounts:
    work: ABCDEFGHIJKLMNOPQRSTUVWXYZ
    personal: ZYXWVUTSRQPONMLKJIHGFEDCBA
  default_account: work
rules:
  - principals: ["user:sylvain@formance.com"]
    accounts: [personal]
    read: ["op://Private/**"]
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(doc)
	cfg, _, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	running := cfg

	if _, err := reloadPolicy(path, running); err != nil {
		t.Fatalf("unchanged accounts: %v", err)
	}
	for name, changed := range map[string]string{
		"alias removed": strings.Replace(doc, "    personal: ZYXWVUTSRQPONMLKJIHGFEDCBA\n", "", 1),
		"alias renamed": strings.ReplaceAll(doc, "personal", "home"),
		"uuid changed":  strings.Replace(doc, "ZYXWVUTSRQPONMLKJIHGFEDCBA", "ZZZZZZZZZZZZZZZZZZZZZZZZZZ", 1),
		"alias added":   strings.Replace(doc, "  default_account:", "    extra: ZZZZZZZZZZZZZZZZZZZZZZZZZZ\n  default_account:", 1),
		"new default":   strings.Replace(doc, "default_account: work", "default_account: personal", 1),
	} {
		write(changed)
		if _, err := reloadPolicy(path, running); err == nil {
			t.Errorf("%s: reload accepted", name)
		}
	}
}

func TestReloadPolicyLegacy(t *testing.T) {
	const legacy = `
op:
  account: ABCDEFGHIJKLMNOPQRSTUVWXYZ
rules:
  - principals: ["user:sylvain@formance.com"]
    read: ["op://Private/**"]
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(legacy)
	cfg, _, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	running := cfg

	accepted := map[string]string{
		"unchanged": legacy,
		// The same account under its legacy alias.
		"explicit default": strings.Replace(legacy, "  account: ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"  accounts:\n    default: ABCDEFGHIJKLMNOPQRSTUVWXYZ\n  default_account: default", 1),
		"implied default": strings.Replace(legacy, "  account: ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"  accounts:\n    default: ABCDEFGHIJKLMNOPQRSTUVWXYZ", 1),
	}
	for name, doc := range accepted {
		write(doc)
		if _, err := reloadPolicy(path, running); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Same UUID, but rules and clients name it differently.
	write(strings.Replace(legacy, "  account: ABCDEFGHIJKLMNOPQRSTUVWXYZ", "  accounts:\n    work: ABCDEFGHIJKLMNOPQRSTUVWXYZ", 1))
	if _, err := reloadPolicy(path, running); err == nil {
		t.Error("renamed legacy account: reload accepted")
	}
}

func TestAgentSpec(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	spec, warning, err := agentSpec(home, "~/cfg.yaml", "/opt/homebrew/bin/opbd")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Config != filepath.Join(home, "cfg.yaml") {
		t.Errorf("config = %q", spec.Config)
	}
	if spec.Opbd != "/opt/homebrew/bin/opbd" {
		t.Errorf("opbd = %q", spec.Opbd)
	}
	if spec.Stderr != filepath.Join(home, "Library/Logs/op-broker.stderr.log") {
		t.Errorf("stderr = %q", spec.Stderr)
	}
	if warning != "" {
		t.Errorf("unexpected warning: %s", warning)
	}

	for _, p := range []string{
		"/opt/homebrew/Caskroom/op-broker/0.1.0/opbd",
		"/nix/store/0xsrhz0swjhf6syswdp1qpmj0qrymnad-op-broker-0.1.0/bin/opbd",
	} {
		if _, warning, err := agentSpec(home, "~/cfg.yaml", p); err != nil || warning == "" {
			t.Errorf("%s: warning = %q, err = %v; want a warning", p, warning, err)
		}
	}
}

func TestAgentMainUsage(t *testing.T) {
	var out bytes.Buffer
	if err := agentMain(nil, &out); err == nil {
		t.Error("no subcommand accepted")
	}
	if err := agentMain([]string{"start"}, &out); err == nil || !strings.Contains(err.Error(), "unknown subcommand") {
		t.Errorf("err = %v", err)
	}
	if err := agentMain([]string{"install", "extra"}, &out); err == nil {
		t.Error("extra argument accepted")
	}
}

func TestCheckExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "opbd")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkExecutable(exe); err != nil {
		t.Errorf("executable rejected: %v", err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{plain, dir, filepath.Join(dir, "missing")} {
		if err := checkExecutable(p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestPrivateReload(t *testing.T) {
	const base = "op:\n  account: ABCDEFGHIJKLMNOPQRSTUVWXYZ\nrules: []\n"
	const nodes = "private_nodes: {server_name: demo.example.ts.net, clients: [nA]}\n"
	cfg, _, err := config.Parse([]byte(base + nodes))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, s := range []string{"", strings.Replace(nodes, "demo.", "other.", 1), nodes + "listen: ':8443'\n", strings.Replace(nodes, "[nA]", "[nB]", 1)} {
		if err := os.WriteFile(path, []byte(base+s), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := reloadPolicy(path, cfg)
		if (err == nil) != strings.Contains(s, "[nB]") {
			t.Errorf("reload %q: %v", s, err)
		}
	}
}

func TestPrivateCertificate(t *testing.T) {
	const name = "broker.example.ts.net"
	st := &ipnstate.Status{Self: &ipnstate.PeerStatus{DNSName: name + "."}}
	calls := 0
	get := func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		calls++
		if hi.ServerName != name {
			t.Fatal("requested a foreign certificate")
		}
		return &tls.Certificate{}, nil
	}
	if _, err := privateTLS(name, st, get); err == nil || calls != 0 {
		t.Fatal("allowed disabled HTTPS")
	}
	st.CertDomains = []string{name, "other.example.ts.net"}
	if _, err := privateTLS("other.example.ts.net", st, get); err == nil || calls != 0 {
		t.Fatal("wrong node accepted")
	}
	tc, err := privateTLS(name, st, get)
	if err != nil {
		t.Fatal(err)
	}
	for _, sni := range []string{"", "other.example.ts.net"} {
		if _, err := tc.GetCertificate(&tls.ClientHelloInfo{ServerName: sni}); err == nil {
			t.Fatal("accepted foreign SNI")
		}
	}
	if _, err := tc.GetCertificate(&tls.ClientHelloInfo{ServerName: name}); err != nil || calls != 2 {
		t.Fatal("missing certificate callback")
	}
}
