package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	t.Setenv("TS_AUTHKEY", "synthetic-only")
	if _, err := OpenPrivate(t.Context(), "demo", c, false); err == nil || !strings.Contains(err.Error(), "TS_AUTHKEY") || strings.Contains(err.Error(), "synthetic-only") {
		t.Fatalf("ambient credentials: %v", err)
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

func isolatedNodeEnv(t *testing.T) {
	for _, k := range nodeOverrides {
		t.Setenv(k, "")
	}
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	t.Setenv("TS_USE_CACHED_NETMAP", "true")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
}

// enrollWithEmptyCache models an existing registration whose cached map
// has enough information to reach Running but no broker peer.
func enrollWithEmptyCache(t *testing.T, ctx context.Context, ctl *testcontrol.Server, cfg Context) string {
	t.Helper()
	ts := &tsnet.Server{ControlURL: ctl.HTTPTestServer.URL}
	cl, err := openPrivate(ctx, "demo", cfg, io.Discard, ts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Close)
	lc, err := ts.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	profile, _, err := lc.ProfileStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := cl.NodeID()
	cl.Close()
	dir := filepath.Join(ts.Dir, "profile-data", string(profile.ID), "netmap-cache")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range ctl.AllNodes() {
		if string(n.StableID) != id {
			continue
		}
		n.CapMap = tailcfg.NodeCapMap{nodecap.CacheNetworkMaps: nil}
		n.HomeDERP = 1 // testRelay's only region
		cache := netmapcache.NewCache(netmapcache.FileStore(dir))
		if err := cache.Store(ctx, &netmap.NetworkMap{SelfNode: n.View(), DERPMap: ctl.DERPMap}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	t.Fatal("enrolled client missing from test control")
	return ""
}

func TestPrivateTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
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
	cfg := Context{Server: "https://" + host + ":8443", Broker: "node:" + string(st.Self.ID), TSNet: &TSNetConfig{Hostname: "alice"}}
	open := func(c Context, login bool) *Client {
		var tty io.Writer
		if login {
			tty = io.Discard
		}
		cl, err := openPrivate(ctx, "demo", c, tty, &tsnet.Server{ControlURL: ctl.HTTPTestServer.URL})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cl.Close)
		return cl
	}
	id := enrollWithEmptyCache(t, ctx, ctl, cfg)
	other := cfg
	other.TSNet = &TSNetConfig{Hostname: "bob"}
	bob := open(other, true)
	if bob.NodeID() == id {
		t.Fatal("duplicate client identity")
	}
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
		Policy:         compile(id, bob.NodeID()),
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
	// Simulate a fresh opb process with the default cache setting.
	t.Setenv("TS_USE_CACHED_NETMAP", "")
	restarting.Store(true)
	alice := open(cfg, false)
	if alice.NodeID() != id {
		t.Fatal("identity changed on restart")
	}
	var unknown x509.UnknownAuthorityError
	if _, err := alice.Environments(ctx); !errors.As(err, &unknown) {
		t.Fatalf("untrusted certificate: %v", err)
	}
	wrong := cfg
	wrong.Broker = "node:" + bob.NodeID()
	reject := open(wrong, true)
	if _, err := reject.Environments(ctx); err == nil || !strings.Contains(err.Error(), "pinned broker") {
		t.Fatalf("wrong broker: %v", err)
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
	srv.SetPolicy(compile())
	if _, err := alice.Environments(ctx); !errors.As(err, &denied) || denied.Code != api.CodeDenied {
		t.Fatalf("revoked client: %v", err)
	}
	alice.hc.CloseIdleConnections()
	if _, err := alice.EnvironmentSecrets(ctx, envID); !errors.As(err, &denied) || denied.Code != api.CodeDenied {
		t.Fatal("revocation lost after reconnect", err)
	}
}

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
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	isolatedNodeEnv(t)
	ctl := &testcontrol.Server{RequireAuth: true, DERPMap: testRelay(t), Logf: logger.Discard}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	tty := &loginTerminal{ctl: ctl}
	c := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	cl, err := openPrivate(ctx, "demo", c, tty, &tsnet.Server{ControlURL: ctl.HTTPTestServer.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if !tty.seen || cl.NodeID() == "" {
		t.Fatal("missing enrollment")
	}
	cl.Close()
	lock, err := lockState("demo", c, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lock.Name(), "node-id"), []byte("nOther"), 0600); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if _, err := openPrivate(ctx, "demo", c, nil, &tsnet.Server{ControlURL: ctl.HTTPTestServer.URL}); !errors.Is(err, errLogin) {
		t.Fatal("changed node accepted", err)
	}
}

func TestPrivateTailnetRequiresLogging(t *testing.T) {
	isolatedNodeEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ctl := &testcontrol.Server{
		DERPMap: testRelay(t), Logf: logger.Discard,
		ModifyFirstMapResponse: func(r *tailcfg.MapResponse, _ *tailcfg.MapRequest) {
			r.Node.CapMap = tailcfg.NodeCapMap{nodecap.DataPlaneAuditLogs: nil}
		},
	}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	cfg := Context{Server: "https://broker.example.ts.net", Broker: "node:nB", TSNet: &TSNetConfig{Hostname: "client"}}
	for _, setting := range []string{"", "true", "false"} {
		t.Run("TS_NO_LOGS_NO_SUPPORT="+setting, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			t.Setenv("TS_NO_LOGS_NO_SUPPORT", setting)
			cl, err := openPrivate(ctx, "demo", cfg, io.Discard, &tsnet.Server{ControlURL: ctl.HTTPTestServer.URL})
			if cl != nil {
				defer cl.Close()
			}
			if setting == "true" {
				if err == nil || !strings.Contains(err.Error(), "TS_NO_LOGS_NO_SUPPORT") {
					t.Fatalf("want actionable logging error, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("enrollment with logging failed: %v", err)
			}
		})
	}
}
