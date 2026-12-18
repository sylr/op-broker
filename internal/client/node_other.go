//go:build !linux

package client

import (
	"context"
	"errors"
	"io"
	"net"
)

var errLinuxOnly = errors.New("private Tailscale nodes require Linux")

func OpenPrivate(string, Context) (*Client, error) { return nil, errLinuxOnly }

func NodeStatus(context.Context, string, Context) (string, error) { return "", errLinuxOnly }

func NodeLogin(context.Context, string, Context, io.Writer) (string, error) {
	return "", errLinuxOnly
}

// Daemon is the opb daemon, which requires Linux.
type Daemon struct {
	Load func() (*Config, error)
	Logf func(format string, args ...any)
}

func (*Daemon) Serve(context.Context, net.Listener) error { return errLinuxOnly }

func (*Daemon) Reload() error { return errLinuxOnly }

func Listen() (net.Listener, error) { return nil, errLinuxOnly }
