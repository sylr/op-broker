package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"

	"github.com/sylr/op-broker/internal/api"
)

// OpenPrivate returns a client for a tsnet context. Its connections go
// through the opb daemon, which owns the private node. TLS, the server
// certificate check and the requests stay in opb.
func OpenPrivate(name string, c Context) (*Client, error) {
	if err := c.validatePrivate(); err != nil {
		return nil, err
	}
	client, err := New(c.Server, Options{Account: c.Account})
	if err != nil {
		return nil, err
	}
	client.base.Path = api.PrivatePrefix
	// Waiting for the daemon's node and dialing the broker come on top of
	// the broker's own request budget.
	client.hc.Timeout += readyWait + dialTimeout
	req := daemonRequest{V: daemonVersion, Op: opConnect, Context: name, Key: stateKey(name, c)}
	client.hc.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, _, err := callDaemon(ctx, req, nil)
		return conn, err
	}
	return client, nil
}

// NodeStatus asks the daemon to verify a context's node and returns its
// stable ID.
func NodeStatus(ctx context.Context, name string, c Context) (string, error) {
	if err := c.validatePrivate(); err != nil {
		return "", err
	}
	conn, resp, err := callDaemon(ctx, daemonRequest{V: daemonVersion, Op: opStatus, Context: name, Key: stateKey(name, c)}, nil)
	if err != nil {
		return "", err
	}
	conn.Close()
	return resp.NodeID, nil
}

// NodeLogin asks the daemon to enroll a context's node and returns its
// stable ID. Authentication URLs go to terminal only.
func NodeLogin(ctx context.Context, name string, c Context, terminal io.Writer) (string, error) {
	if err := c.validatePrivate(); err != nil {
		return "", err
	}
	conn, resp, err := callDaemon(ctx, daemonRequest{V: daemonVersion, Op: opLogin, Context: name, Key: stateKey(name, c)}, func(u string) error {
		_, err := fmt.Fprintln(terminal, "Sign in to Tailscale:", u)
		return err
	})
	if err != nil {
		return "", err
	}
	conn.Close()
	return resp.NodeID, nil
}

// callDaemon sends req and reads responses until the final one. On
// success the connection is returned open: for connect, it is the stream
// to the broker.
func callDaemon(ctx context.Context, req daemonRequest, authURL func(string) error) (net.Conn, daemonResponse, error) {
	path, err := DaemonSocket()
	if err != nil {
		return nil, daemonResponse{}, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, daemonResponse{}, errDaemonDown
		}
		return nil, daemonResponse{}, err
	}
	conn := c.(*net.UnixConn)
	fail := func(err error) (net.Conn, daemonResponse, error) {
		conn.Close()
		return nil, daemonResponse{}, err
	}
	if err := checkPeer(conn); err != nil {
		return fail(fmt.Errorf("opb daemon socket %s: %w", path, err))
	}
	// Abort reads when ctx ends.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := writeLine(conn, req); err != nil {
		// A daemon at capacity answers and closes without reading: its
		// answer may still be waiting.
		var resp daemonResponse
		if readLine(conn, &resp) == nil && resp.Code != "" {
			return fail(&DaemonError{Code: resp.Code})
		}
		return fail(daemonIOError(ctx, err))
	}
	for {
		var resp daemonResponse
		if err := readLine(conn, &resp); err != nil {
			return fail(daemonIOError(ctx, err))
		}
		switch {
		case resp.Code != "":
			return fail(&DaemonError{Code: resp.Code})
		case resp.V != daemonVersion:
			return fail(&DaemonError{Code: codeUnsupportedVersion})
		case resp.OK:
			if !stop() {
				return fail(ctx.Err())
			}
			return conn, resp, nil
		case resp.Event == eventAuthURL && authURL != nil && resp.URL != "":
			if err := authURL(resp.URL); err != nil {
				return fail(err)
			}
		default:
			return fail(errors.New("unexpected response from opb daemon"))
		}
	}
}

func daemonIOError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("opb daemon connection failed: %w", err)
}
