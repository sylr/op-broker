package opcli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sylr/op-broker/internal/api"
)

// fakeEnvOp lists the inventory in $DIR/inventory, or fails if $DIR/fail
// exists, or spins until killed if $DIR/hang exists. It logs each call to $DIR/calls, and after a reveal moves
// $DIR/after over the inventory if it exists, to model a rename during the
// read.
const fakeEnvOp = `#!/bin/sh
echo "$1 $2" >> "$DIR/calls"
case "$1 $2" in
  "environment list")
    [ -f "$DIR/fail" ] && exit 1
    if [ -f "$DIR/hang" ]; then while :; do :; done; fi
    cat "$DIR/inventory" ;;
  "environment secret")
    cat >/dev/null
    [ -f "$DIR/after" ] && mv "$DIR/after" "$DIR/inventory"
    printf '[{"name":"DEMO","value":"synthetic","concealed":true}]' ;;
  *) exit 1 ;;
esac
`

const (
	envAccount = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	envID      = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func newEnvFake(t *testing.T, inventory string) (*Exec, string, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "op")
	script := strings.ReplaceAll(fakeEnvOp, `"$DIR`, `"`+dir)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inventory"), []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	e := NewExec(path, 5*time.Second)
	clock := time.Now()
	e.now = func() time.Time { return clock }
	return e, dir, &clock
}

func inventoryJSON(name string) string {
	return `[{"id":"` + envID + `","name":"` + name + `"}]`
}

func calls(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "calls"))
	return strings.Fields(strings.ReplaceAll(string(b), "environment ", ""))
}

func writeFile(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func allowName(prefix string) func(api.Environment) bool {
	return func(env api.Environment) bool { return strings.HasPrefix(env.Name, prefix) }
}

func TestEnvironmentReadCalls(t *testing.T) {
	ctx := context.Background()
	e, dir, clock := newEnvFake(t, inventoryJSON("app.sandbox"))
	all := func(api.Environment) bool { return true }
	read := func(account, want, what string) {
		t.Helper()
		if _, err := e.EnvironmentSecrets(ctx, account, envID, all); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := strings.Join(calls(t, dir), " "); got != want {
			t.Fatalf("%s: got calls %q, want %q", what, got, want)
		}
	}

	read(envAccount, "list secret list", "cold read")
	// The check after the read refreshed the cache: the next check before
	// a read reuses it.
	read(envAccount, "secret list", "warm read")
	*clock = clock.Add(InventoryTTL)
	read(envAccount, "list secret list", "expired cache")
	// A clock moved back does not make an inventory recent.
	*clock = clock.Add(-time.Second)
	read(envAccount, "list secret list", "clock moved back")
	// Listing refreshes the cache.
	*clock = clock.Add(InventoryTTL)
	if _, err := e.EnvironmentList(ctx, envAccount); err != nil {
		t.Fatal(err)
	}
	calls(t, dir)
	read(envAccount, "secret list", "read after list")
	read("ZYXWVUTSRQPONMLKJIHGFEDCBA", "list secret list", "other account")
}

func TestEnvironmentReadChecks(t *testing.T) {
	ctx := context.Background()
	e, dir, _ := newEnvFake(t, inventoryJSON("app.sandbox"))
	all := func(api.Environment) bool { return true }

	// A rename during the read out of a name grant is refused.
	writeFile(t, dir, "after", inventoryJSON("other.prod"))
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, allowName("app.")); code(t, err) != api.CodeDenied {
		t.Fatalf("rename during a name-granted read: %v", err)
	}
	// The cached renamed entry is refused before reading, after a fresh
	// list confirms it.
	calls(t, dir)
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, allowName("app.")); code(t, err) != api.CodeDenied {
		t.Fatalf("renamed Environment: %v", err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list" {
		t.Fatalf("denied read: got calls %q", got)
	}
	// A rename back into the grant is usable at once: the cache refuses
	// it, so a fresh list decides.
	writeFile(t, dir, "inventory", inventoryJSON("app.sandbox"))
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, allowName("app.")); err != nil {
		t.Fatalf("renamed into the grant: %v", err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list secret list" {
		t.Fatalf("renamed into the grant: got calls %q", got)
	}
	// A policy change applies at once, before any reveal: allow is never
	// cached.
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, func(api.Environment) bool { return false }); code(t, err) != api.CodeDenied {
		t.Fatalf("revoked grant: %v", err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list" {
		t.Fatalf("revoked grant: got calls %q", got)
	}
	// A clash with another Environment's name during the read is refused,
	// whatever the grant.
	calls(t, dir)
	writeFile(t, dir, "after", clashJSON())
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); code(t, err) != api.CodeNotFound {
		t.Fatalf("name clash during the read: %v", err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "secret list" {
		t.Fatalf("clash during the read: got calls %q", got)
	}
}

func TestEnvironmentReadIDs(t *testing.T) {
	ctx := context.Background()
	all := func(api.Environment) bool { return true }
	e, dir, _ := newEnvFake(t, `[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"x"}]`)

	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); code(t, err) != api.CodeNotFound {
		t.Fatalf("missing ID: %v", err)
	}
	// A new Environment is usable at once, despite the cache.
	writeFile(t, dir, "inventory", inventoryJSON("app"))
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err != nil {
		t.Fatalf("new Environment: %v", err)
	}
	// The ID is present: only the clash refuses it.
	e2, dir2, _ := newEnvFake(t, clashJSON())
	if _, err := e2.EnvironmentSecrets(ctx, envAccount, envID, all); code(t, err) != api.CodeNotFound {
		t.Fatalf("ambiguous ID: %v", err)
	}
	if got := strings.Join(calls(t, dir2), " "); got != "list" {
		t.Fatalf("ambiguous ID: got calls %q", got)
	}
}

func TestEnvironmentReadFailedList(t *testing.T) {
	ctx := context.Background()
	all := func(api.Environment) bool { return true }
	e, dir, _ := newEnvFake(t, inventoryJSON("app"))
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err != nil {
		t.Fatal(err)
	}
	calls(t, dir)
	// A failed list drops the cached inventory.
	writeFile(t, dir, "fail", "")
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err == nil {
		t.Fatal("read succeeded despite a failed check after it")
	}
	os.Remove(filepath.Join(dir, "fail"))
	calls(t, dir)
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list secret list" {
		t.Fatalf("after a failed list: got calls %q", got)
	}
	// So does a malformed one.
	writeFile(t, dir, "after", "not json")
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); code(t, err) != api.CodeOpFailed {
		t.Fatalf("malformed list: %v", err)
	}
	writeFile(t, dir, "inventory", inventoryJSON("app"))
	calls(t, dir)
	if _, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list secret list" {
		t.Fatalf("after a malformed list: got calls %q", got)
	}
}

// clashJSON holds envID and another Environment named like it.
func clashJSON() string {
	return `[{"id":"` + envID + `","name":"app"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"` + strings.ToUpper(envID) + `"}]`
}

func TestEnvironmentReadCancelled(t *testing.T) {
	all := func(api.Environment) bool { return true }
	e, dir, _ := newEnvFake(t, inventoryJSON("app"))
	if _, err := e.EnvironmentSecrets(context.Background(), envAccount, envID, all); err != nil {
		t.Fatal(err)
	}
	calls(t, dir)
	// A warm read cancelled during the check after the reveal returns no
	// values, drops the cache and releases the queue slot.
	writeFile(t, dir, "hang", "")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if got, err := e.EnvironmentSecrets(ctx, envAccount, envID, all); err == nil || got != nil {
		t.Fatalf("cancelled read: %v, %v", got, err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "secret list" {
		t.Fatalf("cancelled read: got calls %q", got)
	}
	if err := os.Remove(filepath.Join(dir, "hang")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.EnvironmentSecrets(context.Background(), envAccount, envID, all); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(t, dir), " "); got != "list secret list" {
		t.Fatalf("after a cancelled read: got calls %q", got)
	}
}
