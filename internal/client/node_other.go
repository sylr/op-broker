//go:build !linux

package client

import (
	"context"
	"errors"
)

func OpenPrivate(context.Context, string, Context, bool) (*Client, error) {
	return nil, errors.New("private Tailscale nodes require Linux")
}
