package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn/ipnlocal/netmapcache"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"

	"github.com/sylr/op-broker/internal/api"
	"github.com/sylr/op-broker/internal/opcli"
	"github.com/sylr/op-broker/internal/policy"
	"github.com/sylr/op-broker/internal/server"
)

func TestStateIsolation(t *testing.T) {
	isolatedNodeEnv(t)
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	lock, err := lockState("demo", c, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockState("demo", c, false); err == nil {
		t.Fatal("concurrent use of one state")
	}
	lock.Close()
	other := c
	other.Broker = "node:nOther"
	if _, err := lockState("demo", other, false); !errors.Is(err, errLogin) {
		t.Fatal("broker change reused state")
	}
	if _, err := lockState("other", c, false); !errors.Is(err, errLogin) {
		t.Fatal("context change reused state")
	}
	marker := filepath.Join(lock.Name(), "node-id")
	if err := os.WriteFile(marker, []byte("nA"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(marker, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := lockState("demo", c, false); err == nil {
		t.Fatal("readable state accepted")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", marker); err != nil {
		t.Fatal(err)
	}
	if _, err := lockState("demo", c, false); err == nil {
		t.Fatal("state symlink accepted")
	}
	if err := os.Symlink(dir, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "alias"))
	if _, err := lockState("new", c, true); err == nil {
		t.Fatal("parent symlink accepted")
	}
}

func TestStateFollowsRootSymlinks(t *testing.T) {
	isolatedNodeEnv(t)
	// /lib -> usr/lib on merged-/usr systems stands in for /home -> /var/home.
	info, err := os.Lstat("/lib")
	if err != nil || info.Mode()&fs.ModeSymlink == 0 || !rootOwned(info) {
		t.Skip("/lib is not a root-owned symlink here")
	}
	t.Setenv("XDG_STATE_HOME", "/lib/op-broker-test-absent")
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	if _, err := lockState("demo", c, false); !errors.Is(err, errLogin) {
		t.Fatalf("root-owned parent symlink: got %v, want errLogin", err)
	}
}

type testPeers struct{ lc *local.Client }

func (p testPeers) WhoIs(ctx context.Context, addr string) (policy.Identity, error) {
	who, err := p.lc.WhoIs(ctx, addr)
	if err != nil {
		return policy.Identity{}, err
	}
	return policy.Identity{StableID: string(who.Node.StableID), Tags: who.Node.Tags}, nil
}

type testInventory struct{ opcli.Runner }

const testEnvironmentName = "connectivity.example.test.runtime"

func (testInventory) EnvironmentList(context.Context, string) ([]api.Environment, error) {
	return []api.Environment{{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: testEnvironmentName}}, nil
}

func (testInventory) EnvironmentSecrets(_ context.Context, _, id string, allow func(api.Environment) bool) ([]api.EnvironmentSecret, error) {
	if !allow(api.Environment{ID: id, Name: testEnvironmentName}) {
		return nil, &opcli.Error{Code: api.CodeDenied}
	}
	value, concealed := "synthetic-only", true
	return []api.EnvironmentSecret{{Name: "DEMO", Value: &value, Concealed: &concealed}}, nil
}

// Confine test nodes to a loopback control server and relay.
func testRelay(t *testing.T) *tailcfg.DERPMap {
	relay := derpserver.New(key.NewNode(), logger.Discard)
	srv := httptest.NewTLSServer(derpserver.Handler(relay))
	stun, stop := stuntest.Serve(t)
	t.Cleanup(func() { stop(); relay.Close(); srv.Close() })
	node := &tailcfg.DERPNode{
		Name: "local", RegionID: 1, HostName: "127.0.0.1",
		IPv4: "127.0.0.1", IPv6: "none",
		STUNTestIP: "127.0.0.1", STUNPort: stun.Port,
		DERPPort: srv.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true,
	}
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "local", Nodes: []*tailcfg.DERPNode{node}}}}
}

// privateTempDir returns a temporary directory with mode 0700, whatever
// the umask.
func privateTempDir(t *testing.T) string {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func isolatedNodeEnv(t *testing.T) {
	for _, k := range nodeOverrides {
		t.Setenv(k, "")
	}
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	t.Setenv("TS_USE_CACHED_NETMAP", "true")
	t.Setenv("XDG_STATE_HOME", privateTempDir(t))
	// Unix socket paths are short: keep the runtime directory near the root.
	run, err := os.MkdirTemp("", "opb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	t.Setenv("XDG_RUNTIME_DIR", run)
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
}

// testDaemon runs a Daemon on the test runtime directory. Its configuration
// can change between requests.
type testDaemon struct {
	d    *Daemon
	cfg  atomic.Pointer[Config]
	stop func()
}

func startDaemon(t *testing.T, controlURL string, cfg *Config, logf ...func(string, ...any)) *testDaemon {
	t.Helper()
	td := &testDaemon{}
	td.cfg.Store(cfg)
	td.d = &Daemon{
		Load: func() (*Config, error) { return td.cfg.Load(), nil },
		Logf: t.Logf,
		NewServer: func() *tsnet.Server {
			return &tsnet.Server{ControlURL: controlURL}
		},
	}
	if len(logf) > 0 {
		td.d.Logf = logf[0]
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- td.d.Serve(ctx, ln) }()
	var once sync.Once
	td.stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(td.stop)
	return td
}

func (td *testDaemon) set(name string, c Context) {
	cfg := *td.cfg.Load()
	cfg.Contexts = maps.Clone(cfg.Contexts)
	cfg.Contexts[name] = c
	td.cfg.Store(&cfg)
}

// writeEmptyCache models an existing registration whose cached map has
// enough information to reach Running but no broker peer.
func writeEmptyCache(t *testing.T, ctx context.Context, ctl *testcontrol.Server, n *node) {
	t.Helper()
	profile, _, err := n.lc.ProfileStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(n.ts.Dir, "profile-data", string(profile.ID), "netmap-cache")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, cn := range ctl.AllNodes() {
		if string(cn.StableID) != n.id {
			continue
		}
		cn.CapMap = tailcfg.NodeCapMap{nodecap.CacheNetworkMaps: nil}
		cn.HomeDERP = 1 // testRelay's only region
		cache := netmapcache.NewCache(netmapcache.FileStore(dir))
		if err := cache.Store(ctx, &netmap.NetworkMap{SelfNode: cn.View(), DERPMap: ctl.DERPMap}); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("enrolled client missing from test control")
}

func wantDaemonCode(t *testing.T, what string, err error, code string) {
	t.Helper()
	var de *DaemonError
	if !errors.As(err, &de) || de.Code != code {
		t.Fatalf("%s: got %v, want %s", what, err, code)
	}
}

func TestPrivateTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	isolatedNodeEnv(t)
	ctl := &testcontrol.Server{AllNodesSameUser: true, DERPMap: testRelay(t), DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "example.ts.net", Logf: logger.Discard}
	var restarting atomic.Bool
	ctl.ModifyFirstMapResponse = func(r *tailcfg.MapResponse, _ *tailcfg.MapRequest) {
		if r.Node.Hostinfo.Hostname() == "alice" && restarting.Swap(false) {
			// A cached node can reach Running before the live peer list arrives.
			time.Sleep(650 * time.Millisecond)
		}
	}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	broker := &tsnet.Server{Dir: t.TempDir(), Hostname: "broker", ControlURL: ctl.HTTPTestServer.URL, UserLogf: logger.Discard}
	defer broker.Close()
	st, err := broker.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := broker.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	const host = "broker.example.ts.net"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	aliceCfg := Context{Server: "https://" + host + ":8443", Broker: "node:" + string(st.Self.ID), TSNet: &TSNetConfig{Hostname: "alice"}}
	bobCfg := aliceCfg
	bobCfg.TSNet = &TSNetConfig{Hostname: "bob"}
	cfg := &Config{Contexts: map[string]Context{"alice": aliceCfg, "bob": bobCfg}}

	// Enroll both contexts through a first daemon.
	first := startDaemon(t, ctl.HTTPTestServer.URL, cfg)
	if _, err := NodeStatus(ctx, "alice", aliceCfg); err == nil {
		t.Fatal("status before enrollment")
	} else {
		wantDaemonCode(t, "status before enrollment", err, codeNotLoggedIn)
	}
	id, err := NodeLogin(ctx, "alice", aliceCfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := NodeLogin(ctx, "bob", bobCfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if bobID == id {
		t.Fatal("duplicate client identity")
	}
	if again, err := NodeLogin(ctx, "alice", aliceCfg, io.Discard); err != nil || again != id {
		t.Fatalf("login on a running node: %q %v", again, err)
	}
	gone, cancelLogin := context.WithCancel(ctx)
	cancelLogin()
	if _, err := first.d.login(gone, "alice", aliceCfg, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("abandoned login: %v", err)
	}
	if got, err := NodeStatus(ctx, "alice", aliceCfg); err != nil || got != id {
		t.Fatalf("abandoned login stopped the node: %q %v", got, err)
	}
	first.d.mu.Lock()
	aliceNode := first.d.nodes[stateKey("alice", aliceCfg)]
	first.d.mu.Unlock()
	writeEmptyCache(t, ctx, ctl, aliceNode)
	first.stop()

	compile := func(ids ...string) *policy.Policy {
		var rules []policy.Rule
		if len(ids) > 0 {
			rules = []policy.Rule{{Principals: []string{"node:" + id}, Accounts: []string{"work"}, EnvironmentNames: []string{"connectivity.*.runtime"}}}
		}
		p, err := policy.CompilePrivate(rules, []string{"work"}, "work", ids)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	srv := server.New(server.Config{
		WhoIs:          testPeers{lc},
		Policy:         compile(id, bobID),
		Runner:         testInventory{},
		Accounts:       map[string]string{"work": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		DefaultAccount: "work",
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hosts:          []string{host},
		RequestTimeout: time.Second,
	})
	ln, err := broker.Listen("tcp", ":8443")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv}
	defer httpSrv.Close()
	go httpSrv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))

	// A restarted daemon starts enrolled nodes on its own and waits for a
	// live peer list.
	t.Setenv("TS_USE_CACHED_NETMAP", "true")
	restarting.Store(true)
	second := startDaemon(t, ctl.HTTPTestServer.URL, cfg)
	if got, err := NodeStatus(ctx, "alice", aliceCfg); err != nil || got != id {
		t.Fatalf("identity changed on restart: %q %v", got, err)
	}
	open := func(name string, c Context) *Client {
		cl, err := OpenPrivate(name, c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cl.Close)
		return cl
	}
	alice, bob := open("alice", aliceCfg), open("bob", bobCfg)
	var unknown x509.UnknownAuthorityError
	if _, err := alice.Environments(ctx); !errors.As(err, &unknown) {
		t.Fatalf("untrusted certificate: %v", err)
	}

	// A context the daemon does not know yet is picked up by a reload.
	wrongCfg := aliceCfg
	wrongCfg.Broker = "node:" + bobID
	reject := open("wrong", wrongCfg)
	if _, err := reject.Environments(ctx); err == nil {
		t.Fatal("unknown context served")
	} else {
		wantDaemonCode(t, "unknown context", err, codeUnknownContext)
	}
	second.set("wrong", wrongCfg)
	if _, err := reject.Environments(ctx); err == nil {
		t.Fatal("unenrolled context served")
	} else {
		wantDaemonCode(t, "unenrolled context", err, codeNotLoggedIn)
	}
	if _, err := NodeLogin(ctx, "wrong", wrongCfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := reject.Environments(ctx); err == nil {
		t.Fatal("wrong broker accepted")
	} else {
		wantDaemonCode(t, "wrong broker", err, codeBrokerNotInNetmap)
	}
	// A context renamed in opb's configuration but not the daemon's.
	stale := aliceCfg
	stale.TSNet = &TSNetConfig{Hostname: "alice2"}
	if _, err := open("alice", stale).Environments(ctx); err == nil {
		t.Fatal("mismatched context served")
	} else {
		wantDaemonCode(t, "mismatched context", err, codeUnknownContext)
	}

	// Install the synthetic root only in this test's transports.
	for _, c := range []*Client{alice, bob} {
		tr := c.hc.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, ClientSessionCache: tls.NewLRUClientSessionCache(1)}
		c.hc.Transport = tr
	}
	if list, err := alice.Environments(ctx); err != nil || len(list) != 1 {
		t.Fatalf("Alice: %v %v", list, err)
	}
	// A new command: a fresh client, so a new tunnel and TLS handshake.
	began := time.Now()
	fresh := open("alice", aliceCfg)
	fresh.hc.Transport = alice.hc.Transport.(*http.Transport).Clone()
	if _, err := fresh.Environments(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("warm request through the daemon: %v", time.Since(began))
	if list, err := bob.Environments(ctx); err != nil || len(list) != 0 {
		t.Fatalf("Bob: %v %v", list, err)
	}
	const envID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	var denied *Error
	if got, err := alice.EnvironmentSecrets(ctx, envID); err != nil || len(got) != 1 || *got[0].Value != "synthetic-only" {
		t.Fatal("Alice reveal failed", err)
	}
	if _, err := bob.EnvironmentSecrets(ctx, envID); !errors.As(err, &denied) || denied.Code != api.CodeDenied {
		t.Fatal("Bob reveal was not denied", err)
	}

	// Concurrent requests share the node.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := open("alice", aliceCfg)
			c.hc.Transport = alice.hc.Transport.(*http.Transport).Clone()
			_, err := c.Environments(ctx)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent request:", err)
		}
	}

	srv.SetPolicy(compile())
	if _, err := alice.Environments(ctx); !errors.As(err, &denied) || denied.Code != api.CodeDenied {
		t.Fatalf("revoked client: %v", err)
	}
	alice.hc.CloseIdleConnections()
	if _, err := alice.EnvironmentSecrets(ctx, envID); !errors.As(err, &denied) || denied.Code != api.CodeDenied {
		t.Fatal("revocation lost after reconnect", err)
	}

	// Removing a context stops its node on reload.
	cfg2 := *cfg
	cfg2.Contexts = map[string]Context{"alice": aliceCfg}
	second.cfg.Store(&cfg2)
	if err := second.d.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := NodeStatus(ctx, "bob", bobCfg); err == nil {
		t.Fatal("removed context still served")
	}

	second.stop()
	alice.hc.CloseIdleConnections()
	if _, err := alice.Environments(ctx); !errors.Is(err, errDaemonDown) {
		t.Fatalf("daemon down: %v", err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

type loginTerminal struct {
	ctl  *testcontrol.Server
	seen bool
}

func (w *loginTerminal) Write(b []byte) (int, error) {
	if !w.ctl.CompleteAuth(strings.TrimSpace(string(b))) {
		return 0, errors.New("unexpected login prompt")
	}
	w.seen = true
	return len(b), nil
}

func TestInteractiveEnrollment(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	isolatedNodeEnv(t)
	ctl := &testcontrol.Server{RequireAuth: true, DERPMap: testRelay(t), Logf: logger.Discard}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	var logs strings.Builder
	var mu sync.Mutex
	td := startDaemon(t, ctl.HTTPTestServer.URL, &Config{Contexts: map[string]Context{"demo": c}}, func(f string, a ...any) {
		mu.Lock()
		fmt.Fprintf(&logs, f+"\n", a...)
		mu.Unlock()
	})
	tty := &loginTerminal{ctl: ctl}
	id, err := NodeLogin(ctx, "demo", c, tty)
	if err != nil {
		t.Fatal(err)
	}
	if !tty.seen || id == "" {
		t.Fatal("missing enrollment")
	}
	mu.Lock()
	if strings.Contains(logs.String(), "/auth/") {
		t.Fatal("authentication URL logged")
	}
	mu.Unlock()

	// A context removed while its login is in progress stays removed.
	other := c
	other.TSNet = &TSNetConfig{Hostname: "other"}
	td.set("other", other)
	_, err = NodeLogin(ctx, "other", other, writerFunc(func(b []byte) (int, error) {
		td.cfg.Store(&Config{Contexts: map[string]Context{"demo": c}})
		if err := td.d.Reload(); err != nil {
			return 0, err
		}
		return tty.Write(b)
	}))
	wantDaemonCode(t, "login of a removed context", err, codeUnknownContext)
	lock, err := lockState("other", other, false)
	if err != nil {
		t.Fatalf("removed context kept its node: %v", err)
	}
	if _, err := os.Stat(filepath.Join(lock.Name(), "node-id")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removed context was enrolled: %v", err)
	}
	lock.Close()
	td.stop()

	lock, err = lockState("demo", c, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lock.Name(), "node-id"), []byte("nOther"), 0600); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	startDaemon(t, ctl.HTTPTestServer.URL, &Config{Contexts: map[string]Context{"demo": c}})
	if _, err := NodeStatus(ctx, "demo", c); err == nil {
		t.Fatal("changed node accepted")
	} else {
		wantDaemonCode(t, "changed node", err, codeNotLoggedIn)
	}
}

func TestPrivateTailnetRequiresLogging(t *testing.T) {
	isolatedNodeEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctl := &testcontrol.Server{
		DERPMap: testRelay(t), Logf: logger.Discard,
		ModifyFirstMapResponse: func(r *tailcfg.MapResponse, _ *tailcfg.MapRequest) {
			r.Node.CapMap = tailcfg.NodeCapMap{nodecap.DataPlaneAuditLogs: nil}
		},
	}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	for _, setting := range []string{"", "true", "false"} {
		t.Run("TS_NO_LOGS_NO_SUPPORT="+setting, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", privateTempDir(t))
			t.Setenv("TS_NO_LOGS_NO_SUPPORT", setting)
			td := startDaemon(t, ctl.HTTPTestServer.URL, &Config{Contexts: map[string]Context{"demo": c}})
			defer td.stop()
			_, err := NodeLogin(ctx, "demo", c, io.Discard)
			if setting == "true" {
				wantDaemonCode(t, "logging opt-out", err, codeLoggingRequired)
			} else if err != nil {
				t.Fatalf("enrollment with logging failed: %v", err)
			}
		})
	}
}

// rawDaemon sends one raw request line and returns the first response.
func rawDaemon(t *testing.T, line string) daemonResponse {
	t.Helper()
	path, err := DaemonSocket()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, line); err != nil {
		t.Fatal(err)
	}
	var resp daemonResponse
	if err := readLine(c, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestDaemonProtocol(t *testing.T) {
	isolatedNodeEnv(t)
	ctx := t.Context()
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	cfg := &Config{Contexts: map[string]Context{"demo": c}}

	if _, err := NodeStatus(ctx, "demo", c); !errors.Is(err, errDaemonDown) {
		t.Fatalf("no daemon: %v", err)
	}
	t.Run("ambient credentials", func(t *testing.T) {
		t.Setenv("TS_AUTHKEY", "synthetic-only")
		ln, err := Listen()
		if err != nil {
			t.Fatal(err)
		}
		d := &Daemon{Load: func() (*Config, error) { return cfg, nil }}
		if err := d.Serve(ctx, ln); err == nil || !strings.Contains(err.Error(), "TS_AUTHKEY") || strings.Contains(err.Error(), "synthetic-only") {
			t.Fatalf("ambient credentials: %v", err)
		}
		ln.Close()
	})

	startDaemon(t, "http://127.0.0.1:1", cfg)
	path, _ := DaemonSocket()
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	if _, err := Listen(); err == nil || !strings.Contains(err.Error(), "already listening") {
		t.Fatalf("second daemon: %v", err)
	}
	// Even when the running daemon's socket cannot be dialed.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(); err == nil || !strings.Contains(err.Error(), "already listening") {
		t.Fatalf("second daemon, unreachable socket: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	key := stateKey("demo", c)
	for line, code := range map[string]string{
		"not json\n": codeBadRequest,
		`{"v":2,"op":"status","context":"demo","key":"` + key + `"}` + "\n":  codeUnsupportedVersion,
		`{"v":1,"op":"status","context":"demo","key":"0000"}` + "\n":         codeUnknownContext,
		`{"v":1,"op":"status","context":"other","key":"` + key + `"}` + "\n": codeUnknownContext,
		`{"v":1,"op":"bogus","context":"demo","key":"` + key + `"}` + "\n":   codeBadRequest,
		`{"v":1,"op":"connect","context":"demo","key":"` + key + `"}` + "\n": codeNotLoggedIn,
		`{"v":1,"op":"status","context":"demo","key":"` + key + `"}` + "\n":  codeNotLoggedIn,
	} {
		if got := rawDaemon(t, line); got.Code != code || got.V != daemonVersion {
			t.Errorf("%s: got %+v, want %s", line, got, code)
		}
	}
	if got := rawDaemon(t, strings.Repeat("x", maxDaemonLine+10)); got.Code != codeBadRequest {
		t.Errorf("long line: %+v", got)
	}
	// Nothing was enrolled by these requests.
	if _, err := lockState("demo", c, false); !errors.Is(err, errLogin) {
		t.Fatalf("state created without login: %v", err)
	}
}

func TestDaemonRaces(t *testing.T) {
	isolatedNodeEnv(t)
	ctx := t.Context()
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	cfg := &Config{Contexts: map[string]Context{"demo": c}}

	// A reload, as from an early SIGHUP, can come before Serve.
	var loaded atomic.Pointer[Config]
	loaded.Store(cfg)
	d := &Daemon{
		Load:      func() (*Config, error) { return loaded.Load(), nil },
		Logf:      t.Logf,
		NewServer: func() *tsnet.Server { return &tsnet.Server{ControlURL: "http://127.0.0.1:1"} },
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(sctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })

	// A request that looked the context up before a reload removed it does
	// not start its node again.
	loaded.Store(&Config{})
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.running(ctx, "demo", c); !errors.Is(err, errRemoved) {
		t.Fatalf("removed context: %v", err)
	}
	if _, err := d.login(ctx, "demo", c, nil); !errors.Is(err, errRemoved) {
		t.Fatalf("login of a removed context: %v", err)
	}
	d.mu.Lock()
	if len(d.nodes) != 0 {
		t.Fatal("removed context has a node")
	}
	d.mu.Unlock()

	path, _ := DaemonSocket()
	// A node that failed to start is retried, but not before retryAfter.
	loaded.Store(cfg)
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	key := stateKey("demo", c)
	failed := newNode("demo", c, &tsnet.Server{})
	failed.err, failed.done = errNodeFailed, time.Now()
	close(failed.ready)
	d.mu.Lock()
	prev := d.nodes[key]
	d.nodes[key] = failed
	d.mu.Unlock()
	if prev != nil {
		prev.stop()
	}
	if _, err := d.running(ctx, "demo", c); !errors.Is(err, errNodeFailed) {
		t.Fatalf("failed node: %v", err)
	}
	d.mu.Lock()
	same := d.nodes[key] == failed
	failed.done = time.Now().Add(-2 * retryAfter)
	d.mu.Unlock()
	if !same {
		t.Fatal("failed node restarted before retryAfter")
	}
	if _, err := d.running(ctx, "demo", c); !errors.Is(err, errLogin) {
		t.Fatalf("retried node: %v", err)
	}
	d.mu.Lock()
	if d.nodes[key] == failed {
		t.Fatal("failed node not retried")
	}
	d.mu.Unlock()

	// Login retries a node that failed to start, rather than returning
	// its old error.
	failed = newNode("demo", c, &tsnet.Server{})
	failed.err, failed.done = errNodeFailed, time.Now()
	close(failed.ready)
	d.mu.Lock()
	prev = d.nodes[key]
	d.nodes[key] = failed
	d.mu.Unlock()
	if prev != nil {
		prev.stop()
	}
	lctx, lcancel := context.WithTimeout(ctx, 500*time.Millisecond)
	if _, err := d.login(lctx, "demo", c, func(string) error { return nil }); errors.Is(err, errNodeFailed) {
		t.Fatalf("login returned the failed node's error: %v", err)
	}
	lcancel()

	// A client that goes away while its node starts frees its slot.
	stuck := newNode("demo", c, &tsnet.Server{})
	d.mu.Lock()
	prev = d.nodes[key]
	d.nodes[key] = stuck
	d.mu.Unlock()
	if prev != nil {
		prev.stop()
	}
	for range 4 {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeLine(conn, daemonRequest{V: daemonVersion, Op: opConnect, Context: "demo", Key: key}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		conn.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(d.sem) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d slots held by departed clients", len(d.sem))
		}
		time.Sleep(10 * time.Millisecond)
	}
	d.mu.Lock()
	delete(d.nodes, key)
	d.mu.Unlock()
	close(stuck.ready)

	// At capacity, the daemon answers busy.
	for range maxTunnels {
		idle, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer idle.Close()
	}
	time.Sleep(100 * time.Millisecond)
	for range 20 {
		if _, err := NodeStatus(ctx, "demo", c); err == nil {
			t.Fatal("status at capacity")
		} else {
			wantDaemonCode(t, "at capacity", err, codeBusy)
		}
	}
}

func TestNodeStateErrors(t *testing.T) {
	isolatedNodeEnv(t)
	ctx := t.Context()
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	lock, err := lockState("demo", c, true)
	if err != nil {
		t.Fatal(err)
	}
	dir := lock.Name()
	lock.Close()
	write := func(name, data string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	start := func() error {
		n := newNode("demo", c, &tsnet.Server{ControlURL: "http://127.0.0.1:1"})
		n.start(ctx, nil)
		n.stop()
		if n.started {
			t.Fatal("tsnet started on bad state")
		}
		return n.err
	}

	// Malformed state fails before tsnet allocates anything, and is retried.
	write("node-id", "nAlice", 0o600)
	write("tailscaled.state", "{", 0o600)
	for range 3 {
		if err := start(); err == nil || errors.Is(err, errLogin) {
			t.Fatalf("malformed state: %v", err)
		}
	}
	// So is a JSON null, which Tailscale's store would accept.
	write("tailscaled.state", "null", 0o600)
	if err := start(); err == nil || errors.Is(err, errLogin) {
		t.Fatalf("null state: %v", err)
	}
	// Malformed profile data fails inside tsnet, after it allocated its
	// engine: repeated attempts must not accumulate goroutines.
	write("tailscaled.state", `{"_profiles":"ew=="}`, 0o600)
	n := newNode("demo", c, &tsnet.Server{ControlURL: "http://127.0.0.1:1"})
	n.start(ctx, nil)
	n.stop()
	if n.err == nil || errors.Is(n.err, errLogin) {
		t.Fatalf("malformed profiles: %v", n.err)
	}
	settle := func() int {
		time.Sleep(200 * time.Millisecond)
		return runtime.NumGoroutine()
	}
	base := settle()
	for range 5 {
		n := newNode("demo", c, &tsnet.Server{ControlURL: "http://127.0.0.1:1"})
		n.start(ctx, nil)
		n.stop()
	}
	if after := settle(); after > base+10 {
		t.Fatalf("goroutines grew from %d to %d over failed starts", base, after)
	}
	write("tailscaled.state", "{", 0o600)
	// An unreadable enrollment is not a missing one.
	write("node-id", "nAlice", 0o000)
	if os.Getuid() != 0 {
		if err := start(); err == nil || errors.Is(err, errLogin) {
			t.Fatalf("unreadable enrollment: %v", err)
		}
	}
	if err := os.Remove(filepath.Join(dir, "node-id")); err != nil {
		t.Fatal(err)
	}
	if err := start(); !errors.Is(err, errLogin) {
		t.Fatalf("missing enrollment: %v", err)
	}

	// Waiting for the node comes on top of the request budget.
	cl, err := OpenPrivate("demo", c)
	if err != nil {
		t.Fatal(err)
	}
	if cl.hc.Timeout != Timeout+readyWait+dialTimeout {
		t.Fatalf("private request timeout %v", cl.hc.Timeout)
	}
}

func TestRelayDrain(t *testing.T) {
	old := relayDrain
	relayDrain = 100 * time.Millisecond
	t.Cleanup(func() { relayDrain = old })

	// A broker that reads to EOF but never closes its side.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(io.Discard, c)
		held <- c
	}()
	broker, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, daemonSide := net.Pipe()
	ended := make(chan struct{})
	go func() {
		relay(context.Background(), daemonSide, broker)
		close(ended)
	}()
	client.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("relay kept a half-closed connection")
	}
	(<-held).Close()
}
