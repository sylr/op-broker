package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"github.com/sylr/op-broker/internal/api"
)

var nodeOverrides = []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL"}

// OpenPrivate starts an in-process Tailscale node. Only explicit login can
// create state or present an authentication URL. No system daemon is used.
func OpenPrivate(ctx context.Context, name string, c Context, login bool) (*Client, error) {
	var terminal io.Writer
	if login {
		tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
		if err != nil {
			return nil, errors.New("node login requires a controlling terminal")
		}
		defer tty.Close()
		terminal = tty
	}
	return openPrivate(ctx, name, c, terminal, &tsnet.Server{})
}

func openPrivate(ctx context.Context, name string, c Context, terminal io.Writer, ts *tsnet.Server) (*Client, error) {
	if err := c.validatePrivate(); err != nil {
		return nil, err
	}
	if !configName.MatchString(name) {
		return nil, errors.New("invalid private context name")
	}
	for _, key := range nodeOverrides {
		if os.Getenv(key) != "" {
			return nil, fmt.Errorf("unset %s before using a private node", key)
		}
	}
	client, err := New(c.Server, Options{Account: c.Account})
	if err != nil {
		return nil, err
	}
	login := terminal != nil
	lock, err := lockState(name, c, login)
	if err != nil {
		return nil, err
	}
	defer func() {
		if client.shutdown == nil {
			lock.Close()
		}
	}()
	marker := filepath.Join(lock.Name(), "node-id")
	var enrolled string
	timeout := 30 * time.Second
	if login {
		timeout = 5 * time.Minute
	} else {
		id, err := os.ReadFile(marker)
		if err != nil || !api.ValidNodeID(string(id)) {
			return nil, errLogin
		}
		enrolled = string(id)
		if fi, err := os.Stat(filepath.Join(lock.Name(), "tailscaled.state")); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return nil, errLogin
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ts.Dir = lock.Name()
	ts.Hostname = c.TSNet.Hostname
	ts.UserLogf = logger.Discard
	ts.Logf = logger.Discard
	// Each private command starts its own tsnet node. A disk snapshot can
	// report Running with no peers before the first live map arrives.
	// Require a live map before checking the client identity and broker pin.
	envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
	lc, err := ts.LocalClient()
	if err != nil {
		return nil, errors.New("starting private Tailscale node failed")
	}
	defer func() {
		if client.shutdown == nil {
			ts.Close()
		}
	}()
	if err := waitForLogin(ctx, lc, terminal); err != nil {
		return nil, err
	}
	st, err := ts.Up(ctx)
	if err != nil || !usableClient(st.Self) {
		return nil, errLogin
	}
	client.nodeID = string(st.Self.ID)
	if login {
		if err := WriteFileAtomic(marker, []byte(client.nodeID)); err != nil {
			return nil, err
		}
	} else if enrolled != client.nodeID {
		return nil, errLogin
	}

	client.base.Path = api.PrivatePrefix
	tr := client.hc.Transport.(*http.Transport)
	broker := brokerIdentity{kind: "node", value: strings.TrimPrefix(c.Broker, "node:")}
	tr.DialContext = privateDialer(ts, lc, client.nodeID, client.base.Hostname(), broker)
	client.shutdown = func() {
		ts.Close()
		lock.Close()
	}
	return client, nil
}

func waitForLogin(ctx context.Context, lc *local.Client, terminal io.Writer) error {
	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return errLogin
	}
	defer w.Close()
	for {
		n, err := w.Next()
		if err != nil {
			return errLogin
		}
		if n.ErrMessage != nil {
			// Don't print arbitrary backend messages or authentication URLs.
			if strings.HasPrefix(*n.ErrMessage, "tailnet requires logging to be enabled") {
				return errors.New("tailnet requires logging: unset TS_NO_LOGS_NO_SUPPORT or set it to false")
			}
			return errLogin
		}
		if n.State != nil && *n.State == ipn.Running {
			return nil
		}
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			if terminal == nil {
				return errLogin
			}
			if _, err := fmt.Fprintln(terminal, "Sign in to Tailscale:", *n.BrowseToURL); err != nil {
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

// Resolve only in this node's peer map. tsnet.Dial can also reach the
// host network, so verify both ends of the resulting connection before TLS.
func privateDialer(ts *tsnet.Server, lc *local.Client, self, host string, broker brokerIdentity) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		name, port, err := net.SplitHostPort(addr)
		if err != nil || name != host {
			return nil, errors.New("unexpected private broker address")
		}
		st, err := lc.Status(ctx)
		if err != nil || !usableClient(st.Self) || string(st.Self.ID) != self {
			return nil, errLogin
		}
		ip, err := brokerAddress(st, host, broker.value)
		if err != nil {
			return nil, err
		}
		conn, err := ts.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, err
		}

		src, srcErr := netip.ParseAddrPort(conn.LocalAddr().String())
		dst, dstErr := netip.ParseAddrPort(conn.RemoteAddr().String())
		if srcErr != nil || dstErr != nil || !slices.Contains(st.TailscaleIPs, src.Addr()) || dst.Addr() != ip {
			conn.Close()
			return nil, errors.New("connection is outside the private tailnet")
		}
		who, err := lc.WhoIs(ctx, conn.RemoteAddr().String())
		if err != nil || who.Node == nil || who.Node.Expired || broker.check(who.Node, who.UserProfile) != nil {
			conn.Close()
			return nil, errors.New("private Tailscale peer verification failed")
		}
		return conn, nil
	}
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
	return netip.Addr{}, errors.New("pinned broker not found in private Tailscale peers")
}
