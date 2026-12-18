package client

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The opb daemon protocol runs over a Unix stream socket. Each connection
// carries one operation. The client sends one request line and reads
// response lines until one has ok set or an error code. After a successful
// connect, the socket becomes an opaque byte stream to the broker: opb
// starts TLS on it and the daemon only relays bytes.
//
//	→ {"v":1,"op":"connect","context":"demo","key":"<hex>"}
//	← {"v":1,"ok":true}
//	… TLS between opb and the broker …
//
//	→ {"v":1,"op":"login","context":"demo","key":"<hex>"}
//	← {"v":1,"event":"auth_url","url":"https://login.tailscale.com/…"}
//	← {"v":1,"ok":true,"node_id":"nAlice"}
//
//	← {"v":1,"code":"not_logged_in"}
const daemonVersion = 1

// maxDaemonLine bounds one protocol line.
const maxDaemonLine = 4096

const (
	opConnect = "connect"
	opLogin   = "login"
	opStatus  = "status"
)

type daemonRequest struct {
	V       int    `json:"v"`
	Op      string `json:"op"`
	Context string `json:"context"`
	// Key identifies the context's settings, so that a daemon running with
	// another configuration cannot serve a context of the same name.
	Key string `json:"key"`
}

type daemonResponse struct {
	V      int    `json:"v"`
	OK     bool   `json:"ok,omitempty"`
	NodeID string `json:"node_id,omitempty"`
	Event  string `json:"event,omitempty"`
	URL    string `json:"url,omitempty"`
	Code   string `json:"code,omitempty"`
}

const eventAuthURL = "auth_url"

// Error codes of the daemon protocol.
const (
	codeBadRequest         = "bad_request"
	codeUnsupportedVersion = "unsupported_version"
	codeUnknownContext     = "unknown_context"
	codeNotLoggedIn        = "not_logged_in"
	codeStarting           = "starting"
	codeLoggingRequired    = "logging_required"
	codeNodeFailed         = "node_failed"
	codeBrokerNotInNetmap  = "broker_not_in_netmap"
	codeBrokerUnreachable  = "broker_unreachable"
	codeVerificationFailed = "verification_failed"
	codeBusy               = "busy"
)

var daemonMessages = map[string]string{
	codeBadRequest:         "opb daemon rejected the request",
	codeUnsupportedVersion: "opb daemon speaks another protocol version: restart it with this opb",
	codeUnknownContext:     "opb daemon has no matching private context: restart it with the same configuration as opb",
	codeNotLoggedIn:        "private node is not enrolled or its key expired: run opb node login for this context",
	codeStarting:           "private node is still connecting to Tailscale: try again shortly",
	codeLoggingRequired:    "tailnet requires logging: unset TS_NO_LOGS_NO_SUPPORT or set it to false in the daemon's environment, then restart it",
	codeNodeFailed:         "private Tailscale node failed to start: see the opb daemon log",
	codeBrokerNotInNetmap:  "pinned broker not found in private Tailscale peers",
	codeBrokerUnreachable:  "cannot reach the broker over the private Tailscale node",
	codeVerificationFailed: "private Tailscale peer verification failed",
	codeBusy:               "opb daemon is busy: try again",
}

// DaemonError is an error reported by the opb daemon, or the absence of one.
type DaemonError struct{ Code string }

func (e *DaemonError) Error() string {
	if m, ok := daemonMessages[e.Code]; ok {
		return m
	}
	return fmt.Sprintf("opb daemon error %q", e.Code)
}

// errDaemonDown is returned when no daemon listens on the socket.
var errDaemonDown = errors.New("opb daemon is not running: start it with systemctl --user start opb-daemon, or run opb daemon")

// stateKey identifies a private context's node: its name, HTTPS origin,
// broker pin and client hostname. It also names the node's state directory.
func stateKey(name string, c Context) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{name, c.Server, c.Broker, c.TSNet.Hostname}, "\x00"))))
}

// writeLine writes v as one JSON line.
func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// readLine reads one JSON line into v. It reads byte by byte, so that no
// byte past the newline is consumed: those belong to the relayed stream.
func readLine(r io.Reader, v any) error {
	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, b); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
			return err
		}
		if b[0] == '\n' {
			break
		}
		if len(line) >= maxDaemonLine {
			return errors.New("protocol line too long")
		}
		line = append(line, b[0])
	}
	return json.Unmarshal(line, v)
}
