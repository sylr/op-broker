package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sylr/op-broker/internal/client"
	"github.com/sylr/op-broker/internal/config"
	"github.com/sylr/op-broker/internal/opcli"
	"github.com/sylr/op-broker/internal/policy"
	"github.com/sylr/op-broker/internal/server"
)

const (
	envAccount  = "XXXXXXXXXXXXXXXXXXXXXXXXXX"
	envID       = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	envSentinel = "synthetic-8ce43b-environment-value"
	envConfig   = `op:
  accounts:
    work: XXXXXXXXXXXXXXXXXXXXXXXXXX
    other: YYYYYYYYYYYYYYYYYYYYYYYYYY
  default_account: work
rules:
  - principals: ["node:demo"]
    environments: [aaaaaaaaaaaaaaaaaaaaaaaaaa, bbbbbbbbbbbbbbbbbbbbbbbbbb]
  - principals: ["node:demo"]
    accounts: [work, other]
    read: ["op://**"]
    items: ["op://*/*"]
`
	inventory = `[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"demo","version":1},
 {"id":"cccccccccccccccccccccccccc","name":"private"},
 {"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"demo"}]`
	listArgs = "environment list --account=" + envAccount + " --format=json\n"
)

type demoWhoIs struct{}

func (demoWhoIs) WhoIs(context.Context, string) (policy.Identity, error) {
	return policy.Identity{StableID: "demo"}, nil
}

// Run the real parser and exit handling in a child with isolated settings.
func TestEnvironmentCLI(t *testing.T) {
	if os.Getenv("OPB_TEST_CHILD") == "1" {
		os.Exit(run(context.Background(), os.Args[3:]))
	}
}

func runEnvironment(t *testing.T, url string, want int, args ...string) (string, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestEnvironmentCLI$", "--"}, args...)...)
	cmd.Env = []string{"HOME=" + t.TempDir(), "OPB_SERVER=" + url, "OPB_ALLOW_NON_TAILNET=1", "OPB_TEST_CHILD=1", "GORACE=atexit_sleep_ms=0"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || (want == 0) != (stderr.Len() == 0) || (want != 0 && stdout.Len() != 0) || strings.Contains(stderr.String(), envSentinel) {
		t.Fatalf("%v: want exit %d, got %v, stdout %q, stderr %q", args, want, err, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

func environmentServer(t *testing.T, script string) (*server.Server, string, func() string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	path := filepath.Join(dir, "op")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"$*\" >>\"$HOME/calls\"\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	cfg, pol, err := config.Parse([]byte(envConfig))
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	srv := server.New(server.Config{
		WhoIs: demoWhoIs{}, Policy: pol, Accounts: cfg.Op.Accounts, DefaultAccount: cfg.Op.DefaultAccount,
		Runner: opcli.NewExec(path, time.Second), Hosts: []string{"127.0.0.1", "::1"},
		Logger: slog.New(slog.NewJSONHandler(&audit, nil)), RequestTimeout: 5 * time.Second,
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		if strings.Contains(audit.String(), envSentinel) || strings.Contains(audit.String(), "DEMO_KEY") {
			t.Error("secret in audit")
		}
	})
	return srv, ts.URL, func() string {
		b, err := os.ReadFile(filepath.Join(dir, "calls"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(b)
	}
}

func TestEnvironmentList(t *testing.T) {
	_, url, calls := environmentServer(t, "echo '"+inventory+"'")
	out, _ := runEnvironment(t, url, 0, "--account", "work", "environment", "list", "--format=json")
	if out != `[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"demo"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"demo"}]`+"\n" || calls() != listArgs {
		t.Fatalf("out %q, calls %q", out, calls())
	}
}

func grantEnvironmentNames(t *testing.T, srv *server.Server) {
	t.Helper()
	_, pol, err := config.Parse([]byte(`op:
  accounts:
    work: XXXXXXXXXXXXXXXXXXXXXXXXXX
    other: YYYYYYYYYYYYYYYYYYYYYYYYYY
  default_account: work
rules:
  - principals: ["node:demo"]
    accounts: [work]
    environment_names: ["connectivity.*.runtime"]
`))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetPolicy(pol)
}

func TestEnvironmentNameDiscovery(t *testing.T) {
	const visible = `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"connectivity.demo.sandbox.runtime"}`
	srv, url, calls := environmentServer(t, `echo '[`+visible+`,
		{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"connectivity.demo.sandbox.seed"},
		{"id":"cccccccccccccccccccccccccc","name":"other.demo.sandbox.runtime"}]'`)
	grantEnvironmentNames(t, srv)
	out, _ := runEnvironment(t, url, 0, "environment", "list")
	other, _ := runEnvironment(t, url, 0, "--account", "other", "environment", "list")
	if out != "["+visible+"]\n" || other != "[]\n" || calls() != listArgs {
		t.Fatalf("discovery: work %q, other %q, calls %q", out, other, calls())
	}
}

const revealArgs = "environment secret list --account=" + envAccount + " --reveal --format=json -\n"
const secrets = `[{"name":"DEMO_KEY","value":"  ` + envSentinel + `\n雪\t ","concealed":true},{"name":"EMPTY","value":"","concealed":false}]`

func TestEnvironmentReveal(t *testing.T) {
	_, url, calls := environmentServer(t, `case "$2" in
 list) echo '`+inventory+`' ;;
 secret)
  read -r input
  [ "$input" = '{"id":"`+envID+`"}' ] || exit 1
  printf '%s' '`+strings.Replace(secrets, `"concealed":true`, `"concealed":true,"version":2`, 1)+`' ;;
esac`)
	out, _ := runEnvironment(t, url, 0, "--account", "work", "environment", "secret", "list", envID, "--reveal", "--format=json")
	if out != secrets+"\n" || calls() != listArgs+revealArgs+listArgs {
		t.Fatalf("out %q, calls %q", out, calls())
	}
}

func TestEnvironmentNameReveal(t *testing.T) {
	const allowed = `[{"id":"` + envID + `","name":"connectivity.demo.test.runtime"}]`
	const denied = `[{"id":"` + envID + `","name":"connectivity.demo.test.seed"}]`
	const readCalls = listArgs + revealArgs + listArgs
	for _, tt := range []struct {
		name, before, after, wantCalls string
		exit                           int
	}{
		{"allowed without discovery", allowed, allowed, readCalls, 0},
		{"renamed before reveal", denied, denied, listArgs, 2},
		{"renamed during reveal", allowed, denied, readCalls, 2},
		{"unknown ID", "[]", "[]", listArgs, 2},
		{"removed during reveal", allowed, "[]", readCalls, 2},
		{"name collides with ID", `[{"id":"` + envID + `","name":"connectivity.demo.test.runtime"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"` + envID + `"}]`, "", listArgs, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, url, calls := environmentServer(t, `if [ "$2" = secret ]; then
  read -r input
  [ "$input" = '{"id":"`+envID+`"}' ] || exit 1
  : >"$HOME/read"
  printf '%s' '`+secrets+`'
elif [ -f "$HOME/read" ]; then echo '`+tt.after+`'
else echo '`+tt.before+`'
fi`)
			grantEnvironmentNames(t, srv)
			out, _ := runEnvironment(t, url, tt.exit, "environment", "secret", "list", envID, "--reveal")
			if (tt.exit == 0 && out != secrets+"\n") || calls() != tt.wantCalls {
				t.Fatalf("unexpected result or op calls: %q", calls())
			}
		})
	}
}

func TestEnvironmentDenied(t *testing.T) {
	_, url, calls := environmentServer(t, "exit 1")
	out, _ := runEnvironment(t, url, 0, "--account", "other", "environment", "list", "--format=json")
	if out != "[]\n" {
		t.Fatalf("no grants: %q", out)
	}
	_, known := runEnvironment(t, url, 2, "environment", "secret", "list", "cccccccccccccccccccccccccc", "--reveal")
	_, unknown := runEnvironment(t, url, 2, "environment", "secret", "list", "dddddddddddddddddddddddddd", "--reveal")
	if known != unknown {
		t.Fatal("denial disclosed existence")
	}
	runEnvironment(t, url, 2, "--account", "other", "environment", "secret", "list", envID, "--reveal")
	runEnvironment(t, url, 4, "--account", "unknown", "environment", "list")
	runEnvironment(t, url, 4, "--account", "demo.example", "environment", "list")
	for _, args := range [][]string{
		{"list", "--format=dotenv"}, {"list", "--reveal"}, {"delete", envID},
		{"secret", "list", envID}, {"secret", "list", envID, "--reveal=false"},
		{"secret", "list", "--reveal", "--", "--help"}, {"secret", "list", "--reveal", "-"},
		{"secret", "list", "demo", "--reveal"}, {"secret", "list", envID, "--reveal", "--format=csv"},
	} {
		runEnvironment(t, url, 1, append([]string{"environment"}, args...)...)
	}
	if got := calls(); got != "" {
		t.Fatalf("unexpected op invocations: %s", got)
	}
}

func TestEnvironmentFailures(t *testing.T) {
	for _, tt := range []struct {
		name, script string
		status       int
		hint         string
	}{
		{"old CLI", `echo 'unknown command "secret" for "op environment"' >&2; exit 1`, 1, "Mac CLI"},
		{"locked", `echo 'authorization prompt dismissed' >&2; exit 1`, 3, "locked"},
		{"timeout", "while :; do :; done", 3, "timed out"},
		{"partial", "printf '%s' '" + secrets + "oops'", 1, "unexpected output"},
		{"oversized", "printf '%1100000s' ''; printf '%s' '" + secrets + "'", 1, "unexpected output"},
		{"command failed", "echo '" + envSentinel + "' >&2; exit 1", 1, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, url, _ := environmentServer(t, `if [ "$2" = list ]; then echo '`+inventory+`'; exit; fi
`+tt.script)
			_, diag := runEnvironment(t, url, tt.status, "environment", "secret", "list", envID, "--reveal")
			if !strings.Contains(diag, tt.hint) {
				t.Fatalf("diagnostic: %q", diag)
			}
		})
	}
}

func TestEnvironmentIDResolution(t *testing.T) {
	const replacement = `[{"id":"cccccccccccccccccccccccccc","name":"` + envID + `"}]`
	for _, tt := range []struct {
		name, before, after, wantCalls string
	}{
		{"gone", "[]", "", listArgs},
		{"replaced by name", replacement, "", listArgs},
		{"ID also a name", `[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"renamed"},{"id":"cccccccccccccccccccccccccc","name":"AAAAAAAAAAAAAAAAAAAAAAAAAA"}]`, "", listArgs},
		{"replaced during read", inventory, replacement, listArgs + revealArgs + listArgs},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, url, calls := environmentServer(t, `if [ "$2" = secret ]; then
  : >"$HOME/read"
  printf '%s' '`+secrets+`'
elif [ -f "$HOME/read" ]; then echo '`+tt.after+`'
else echo '`+tt.before+`'
fi`)
			runEnvironment(t, url, 1, "--account", envAccount, "environment", "secret", "list", envID, "--reveal")
			if got := calls(); got != tt.wantCalls {
				t.Fatalf("calls: %q", got)
			}
		})
	}
}

func TestEnvironmentReload(t *testing.T) {
	srv, url, calls := environmentServer(t, "echo '"+inventory+"'")
	list := func(account string) string {
		out, _ := runEnvironment(t, url, 0, "--account", account, "environment", "list")
		return out
	}
	before := list(envAccount)
	if !strings.Contains(before, envID) {
		t.Fatal("UUID did not select work")
	}
	if _, _, err := config.Parse([]byte(strings.ReplaceAll(envConfig, envID, `"*"`))); err == nil {
		t.Fatal("wildcard accepted")
	}
	if list("work") != before {
		t.Fatal("invalid reload changed policy")
	}
	_, next, err := config.Parse([]byte(strings.Replace(envConfig, "    environments:", "    accounts: [other]\n    environments:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetPolicy(next)
	if list("work") != "[]\n" || list("other") != before {
		t.Fatal("incorrect account after reload")
	}
	runEnvironment(t, url, 2, "environment", "secret", "list", envID, "--reveal")
	if calls() != listArgs+listArgs+strings.Replace(listArgs, envAccount, "YYYYYYYYYYYYYYYYYYYYYYYYYY", 1) {
		t.Fatalf("wrong invocations %q", calls())
	}
}

func TestConcurrentEnvironmentReads(t *testing.T) {
	_, url, calls := environmentServer(t, `if [ "$2" = list ]; then echo '`+inventory+`'; else echo '[]'; fi`)
	c, err := client.New(url, client.Options{AllowNonTailnet: true})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			got, err := c.EnvironmentSecrets(t.Context(), envID)
			if err != nil || len(got) != 0 {
				t.Errorf("reveal: %v, %v", got, err)
			}
		})
	}
	wg.Wait()
	// Each check after a read refreshes the inventory the next read checks
	// before revealing.
	if calls() != listArgs+strings.Repeat(revealArgs+listArgs, 4) {
		t.Fatalf("interleaved calls: %q", calls())
	}
}

func TestEnvironmentCancellation(t *testing.T) {
	srv, _, calls := environmentServer(t, `if [ "$2" = list ]; then echo '`+inventory+`'; exit; fi
printf '%s' '`+secrets+`'
while :; do :; done`)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "POST", "http://127.0.0.1/v1/environments/secrets", strings.NewReader(`{"id":"`+envID+`","reveal":true}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeHTTP(rec, req)
	}()
	for !strings.Contains(calls(), revealArgs) {
		select {
		case <-done:
			t.Fatal("reveal did not start")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("cancellation did not interrupt op")
	}
	if rec.Code != http.StatusGatewayTimeout || strings.Contains(rec.Body.String(), envSentinel) || strings.Contains(rec.Body.String(), "DEMO_KEY") || calls() != listArgs+revealArgs {
		t.Fatalf("unexpected failure response or post-check: %d %q", rec.Code, rec.Body)
	}
}
