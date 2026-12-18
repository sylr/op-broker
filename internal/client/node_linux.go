package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	ipnstore "tailscale.com/ipn/store"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"github.com/sylr/op-broker/internal/api"
)

var nodeOverrides = []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL"}

// dialTimeout bounds dialing and verifying the broker.
const dialTimeout = 10 * time.Second

var (
	errLoggingRequired = &DaemonError{Code: codeLoggingRequired}
	// errNodeFailed is a startup failure a later attempt may not have.
	errNodeFailed = &DaemonError{Code: codeNodeFailed}
)

// node is the private Tailscale node of one context, owned by the daemon.
// It holds the state lock for its whole lifetime.
type node struct {
	name string
	cfg  Context
	key  string

	ctx    context.Context // canceled to abandon start
	cancel context.CancelFunc
	ready  chan struct{} // closed when start returns
	err    error         // start's result, set before ready is closed
	done   time.Time     // when start returned
	id     string
	ts     *tsnet.Server
	lc     *local.Client

	started   bool // ts was started, even partly
	lock      *os.File
	closeOnce sync.Once
}

func newNode(name string, c Context, ts *tsnet.Server) *node {
	ctx, cancel := context.WithCancel(context.Background())
	return &node{name: name, cfg: c, key: stateKey(name, c), ts: ts, ctx: ctx, cancel: cancel, ready: make(chan struct{})}
}

// start brings the node up and closes ready. Only login (authURL set) can
// create state or relay an authentication URL. start gives up when ctx ends
// or the node is stopped. Until then, tsnet keeps retrying the control plane.
func (n *node) start(ctx context.Context, authURL func(string) error) {
	defer close(n.ready)
	defer context.AfterFunc(ctx, n.cancel)()
	if n.err = n.up(n.ctx, authURL); n.err != nil {
		n.release()
	}
	n.done = time.Now()
}

func (n *node) up(ctx context.Context, authURL func(string) error) error {
	login := authURL != nil
	lock, err := lockState(n.name, n.cfg, login)
	if err != nil {
		return err
	}
	n.lock = lock
	stateFile := filepath.Join(lock.Name(), "tailscaled.state")
	var enrolled string
	if !login {
		// Only missing or invalid enrollment needs a login. Other errors
		// may clear: report them as retryable.
		id, err := os.ReadFile(filepath.Join(lock.Name(), "node-id"))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return errLogin
		case err != nil:
			return fmt.Errorf("reading node enrollment: %w", err)
		case !api.ValidNodeID(string(id)):
			return errLogin
		}
		enrolled = string(id)
		fi, err := os.Stat(stateFile)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return errLogin
		case err != nil:
			return fmt.Errorf("reading node state: %w", err)
		case !fi.Mode().IsRegular() || fi.Size() == 0:
			return errLogin
		}
	}
	// Open the state before tsnet allocates anything: tsnet does not
	// release its engine when opening the state fails. Tailscale's file
	// store accepts a JSON null, then panics writing to it.
	if err := checkStateFile(stateFile); err != nil {
		return err
	}
	store, err := ipnstore.New(logger.Discard, stateFile)
	if err != nil {
		return fmt.Errorf("opening node state %s: %w", stateFile, err)
	}
	n.ts.Store = store
	n.ts.Dir = lock.Name()
	n.ts.Hostname = n.cfg.TSNet.Hostname
	n.ts.UserLogf = logger.Discard
	n.ts.Logf = logger.Discard
	n.started = true
	lc, err := n.ts.LocalClient()
	if err != nil {
		return errNodeFailed
	}
	n.lc = lc
	if err := waitForLogin(ctx, lc, authURL); err != nil {
		return err
	}
	st, err := n.ts.Up(ctx)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return errNodeFailed
	case !usableClient(st.Self):
		// Expired or tagged: only a new login can fix it.
		return errLogin
	}
	n.id = string(st.Self.ID)
	if !login && enrolled != n.id {
		return errLogin
	}
	return nil
}

// checkStateFile rejects node state that is not a JSON object. A missing or
// empty file is left to the caller.
func checkStateFile(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(b) == 0 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading node state: %w", err)
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return fmt.Errorf("node state %s is not a JSON object: remove the directory and run opb node login", path)
	}
	return nil
}

// enroll records the node's identity, so that the daemon starts it again.
func (n *node) enroll() error {
	return WriteFileAtomic(filepath.Join(n.lock.Name(), "node-id"), []byte(n.id))
}

// stop abandons any start in progress, then stops the node and releases
// its state.
func (n *node) stop() {
	n.cancel()
	<-n.ready
	n.release()
}

func (n *node) release() {
	n.closeOnce.Do(func() {
		if n.started {
			n.ts.Close()
			// tsnet registers its engine for cleanup only once its backend
			// exists: when starting failed before that, close it here. A
			// second Close of the engine does nothing.
			if n.lc == nil && n.ts.Sys() != nil {
				if eng, ok := n.ts.Sys().Engine.GetOK(); ok {
					eng.Close()
				}
			}
		}
		if n.lock != nil {
			n.lock.Close()
		}
	})
}

// wait waits up to d for the node to start.
func (n *node) wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-n.ready:
		return n.err
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return &DaemonError{Code: codeStarting}
	}
}

// self checks that the node is still running as its enrolled identity. It
// returns errNodeFailed when the node's status cannot be read.
func (n *node) self(ctx context.Context) (*ipnstate.Status, error) {
	st, err := n.lc.Status(ctx)
	if err != nil {
		return nil, errNodeFailed
	}
	if st.BackendState != ipn.Running.String() || !usableClient(st.Self) || string(st.Self.ID) != n.id {
		return nil, errLogin
	}
	return st, nil
}

// dial connects to the pinned broker. It resolves the broker only in this
// node's peer map. tsnet.Dial can also reach the host network, so both ends
// of the resulting connection are verified.
func (n *node) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	u, err := url.Parse(n.cfg.Server)
	if err != nil {
		return nil, err
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	st, err := n.self(ctx)
	if err != nil {
		return nil, err
	}
	broker := brokerIdentity{kind: "node", value: strings.TrimPrefix(n.cfg.Broker, "node:")}
	ip, err := brokerAddress(st, host, broker.value)
	if err != nil {
		return nil, err
	}
	conn, err := n.ts.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return nil, &DaemonError{Code: codeBrokerUnreachable}
	}
	// An aborted connection, from a reset or a node stopping, reports nil
	// addresses.
	local, remote := conn.LocalAddr(), conn.RemoteAddr()
	if local == nil || remote == nil {
		conn.Close()
		return nil, &DaemonError{Code: codeBrokerUnreachable}
	}
	src, srcErr := netip.ParseAddrPort(local.String())
	dst, dstErr := netip.ParseAddrPort(remote.String())
	if srcErr != nil || dstErr != nil || !slices.Contains(st.TailscaleIPs, src.Addr()) || dst.Addr() != ip {
		conn.Close()
		return nil, &DaemonError{Code: codeVerificationFailed}
	}
	who, err := n.lc.WhoIs(ctx, dst.String())
	if err != nil || who.Node == nil || who.Node.Expired || broker.check(who.Node, who.UserProfile) != nil {
		conn.Close()
		return nil, &DaemonError{Code: codeVerificationFailed}
	}
	return conn, nil
}

// waitForLogin waits for the node to run. It relays authentication URLs to
// authURL, and fails with errLogin when one is needed and authURL is nil.
// Other backend errors, such as registration rate limits, may be transient:
// without login it keeps waiting while tsnet retries. Login reports them,
// since the user is waiting.
func waitForLogin(ctx context.Context, lc *local.Client, authURL func(string) error) error {
	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errNodeFailed
	}
	defer w.Close()
	for {
		n, err := w.Next()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errNodeFailed
		}
		if n.ErrMessage != nil {
			// Don't log arbitrary backend messages or authentication URLs.
			if strings.HasPrefix(*n.ErrMessage, "tailnet requires logging to be enabled") {
				return errLoggingRequired
			}
			if authURL != nil {
				return errNodeFailed
			}
			continue
		}
		if n.State != nil && *n.State == ipn.Running {
			return nil
		}
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			if authURL == nil {
				return errLogin
			}
			if err := authURL(*n.BrowseToURL); err != nil {
				return err
			}
		}
	}
}

func usablePeer(p *ipnstate.PeerStatus) bool {
	return p != nil && api.ValidNodeID(string(p.ID)) && !p.Expired && (p.KeyExpiry == nil || p.KeyExpiry.After(time.Now()))
}

func usableClient(p *ipnstate.PeerStatus) bool {
	return usablePeer(p) && (p.Tags == nil || p.Tags.Len() == 0)
}

func brokerAddress(st *ipnstate.Status, host, id string) (netip.Addr, error) {
	for _, peer := range st.Peer {
		if !usablePeer(peer) || string(peer.ID) != id || strings.TrimSuffix(peer.DNSName, ".") != host {
			continue
		}
		for _, ip := range peer.TailscaleIPs {
			if isTailnetAddr(ip) {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, &DaemonError{Code: codeBrokerNotInNetmap}
}
