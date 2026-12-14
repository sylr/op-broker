// Package client talks to an opbd server and implements the opb commands.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/sylr/op-broker/internal/api"
	"github.com/sylr/op-broker/internal/ref"
)

const (
	// DefaultServer is used when neither --server nor OPB_SERVER is set.
	DefaultServer = "http://op-broker"
	// Timeout bounds a whole request. It is longer than the server's request
	// deadline so that server-side errors are reported rather than cut off.
	Timeout = 150 * time.Second
)

// Error is an error reported by the server.
type Error struct {
	Status int
	Code   api.Code
	Refs   []string
	// Hint, if set, is a likely cause the client adds to the message.
	Hint string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("server returned HTTP %d", e.Status)
	}
	msg := e.Code.Message()
	if len(e.Refs) > 0 {
		msg += ": " + strings.Join(e.Refs, ", ")
	}
	if e.Hint != "" {
		msg += " (" + e.Hint + ")"
	}
	return msg
}

// tailnetPrefixes are the address ranges Tailscale assigns to nodes.
var tailnetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// Options configures a Client.
type Options struct {
	// AllowNonTailnet allows connecting to addresses outside the Tailscale
	// ranges. By default the client refuses them, so that a server name
	// resolved through LAN DNS, mDNS or a search domain cannot impersonate
	// the broker when MagicDNS is unavailable.
	AllowNonTailnet bool
	// Verify, if set, authenticates every new connection. Address ranges
	// alone do not authenticate the broker: other networks use the same
	// CGNAT range.
	Verify Verifier
	// Account is the alias or UUID of the server-side account every
	// request reads from. Empty means the server's default account.
	Account string
}

// Client is an opbd client.
type Client struct {
	base     *url.URL
	hc       *http.Client
	account  string
	nodeID   string
	shutdown func()
}

// NodeID returns the stable ID of the private client node.
func (c *Client) NodeID() string { return c.nodeID }

// Close releases any private node and its state lock.
func (c *Client) Close() {
	c.hc.CloseIdleConnections()
	if c.shutdown != nil {
		c.shutdown()
		c.shutdown = nil
	}
}

// New returns a client for the server at addr (a URL or a bare host name).
func New(addr string, opts Options) (*Client, error) {
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid server address: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("invalid server address %q", addr)
	}
	if opts.Account != "" && !api.ValidAccount(opts.Account) {
		return nil, fmt.Errorf("invalid account %q", opts.Account)
	}
	return &Client{base: u, hc: newHTTPClient(opts), account: opts.Account}, nil
}

// newHTTPClient returns an HTTP client that never uses a proxy (a proxy would
// see responses in clear and become the identity the server authorizes) and
// never follows redirects.
func newHTTPClient(opts Options) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !opts.AllowNonTailnet {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !isTailnetAddr(ap.Addr()) {
				return fmt.Errorf("refusing to connect to %s: not a tailnet address", ap.Addr())
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil || opts.Verify == nil {
					return conn, err
				}
				if err := opts.Verify(ctx, conn.RemoteAddr().String()); err != nil {
					conn.Close()
					return nil, err
				}
				return conn, nil
			},
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        1,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("refusing to follow redirect")
		},
	}
}

func isTailnetAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range tailnetPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Resolve returns the value of each ref, keyed by ref.
func (c *Client) Resolve(ctx context.Context, refs []string) (map[string]string, error) {
	var resp api.ResolveResponse
	body, err := c.post(ctx, "/v1/resolve", api.ResolveRequest{Refs: refs, Account: c.account})
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decoding server response: %w", err)
	}
	for _, r := range refs {
		if _, ok := resp.Values[r]; !ok {
			return nil, fmt.Errorf("server response is missing %s", r)
		}
	}
	return resp.Values, nil
}

// Item returns the JSON representation of a whole item.
func (c *Client) Item(ctx context.Context, vault, item string) ([]byte, error) {
	// Checked here, as the server does, so that a bad request with an
	// account means a broker without accounts (see post).
	if err := ref.ValidComponent(vault); err != nil {
		return nil, fmt.Errorf("invalid vault %q: %w", vault, err)
	}
	if err := ref.ValidComponent(item); err != nil || item == "-" {
		return nil, fmt.Errorf("invalid item %q", item)
	}
	return c.post(ctx, "/v1/item", api.ItemRequest{Vault: vault, Item: item, Account: c.account})
}

func (c *Client) post(ctx context.Context, path string, reqBody any) ([]byte, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, api.MaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > api.MaxResponseBytes {
		return nil, errors.New("server response too large")
	}
	if resp.StatusCode != http.StatusOK {
		var eb api.ErrorBody
		if json.Unmarshal(body, &eb) != nil || eb.Error.Code == "" {
			return nil, &Error{Status: resp.StatusCode}
		}
		e := &Error{Status: resp.StatusCode, Code: eb.Error.Code, Refs: eb.Error.Refs}
		switch {
		case e.Code == api.CodeUnknownAccount && c.account != "":
			e.Hint = fmt.Sprintf("%q is neither an alias nor an account UUID configured on the broker", c.account)
		case e.Code == api.CodeBadRequest && len(e.Refs) == 0 && c.account != "":
			// Brokers without multi-account support reject the account
			// field as a bad request. Requests are checked before they
			// are sent, and bad references come with Refs.
			e.Hint = "the broker may predate multi-account support"
		}
		return nil, e
	}
	return body, nil
}
