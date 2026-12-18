package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonLoaderDefaultConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "op-broker", "opb.yaml")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("contexts:\n  demo:\n    server: https://op-broker.example.ts.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPB_CONFIG", "")
	load := daemonLoader(&globals{getenv: os.Getenv})
	cfg, err := load()
	if err != nil || len(cfg.Contexts) != 1 {
		t.Fatalf("first load: %v %v", cfg, err)
	}
	// A default file that goes missing is an empty configuration.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if cfg, err = load(); err != nil || len(cfg.Contexts) != 0 {
		t.Fatalf("missing default: %v %v", cfg, err)
	}

	// An explicit file must exist.
	explicit := filepath.Join(dir, "explicit.yaml")
	if err := os.WriteFile(explicit, []byte("contexts: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load = daemonLoader(&globals{getenv: os.Getenv, configPath: explicit})
	if _, err := load(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(explicit); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil {
		t.Fatal("missing explicit configuration accepted")
	}
}
