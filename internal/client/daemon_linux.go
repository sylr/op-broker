package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

const (
	// readyWait bounds how long a request waits for a starting node.
	readyWait = 30 * time.Second
	// loginTimeout bounds an interactive login.
	loginTimeout = 5 * time.Minute
	// handshakeTimeout bounds reading a request line.
	handshakeTimeout = 5 * time.Second
	// maxTunnels bounds concurrent daemon connections.
	maxTunnels = 64
	// retryAfter is how long a node that failed to start is left failed
	// before a request starts it again.
	retryAfter = 5 * time.Second
)

// relayDrain bounds how long a relay keeps one direction open after the
// other ended. A variable for tests.
var relayDrain = 10 * time.Second

var (
	errRemoved = &DaemonError{Code: codeUnknownContext}
)

// Daemon keeps the private Tailscale node of each enrolled tsnet context
// running and serves opb over a Unix socket. For a connect request it dials
// the pinned broker, verifies it, then relays bytes without reading them:
// TLS runs end to end between opb and the broker, and the broker identifies
// the caller with WhoIs on the daemon's node.
type Daemon struct {
	// Load reads the opb configuration. The daemon calls it at startup, on
	// Reload, and when a request names a context it does not know.
	Load func() (*Config, error)
	// Logf logs daemon events. Authentication URLs are never logged.
	Logf func(format string, args ...any)
	// NewServer returns an unstarted tsnet server. Tests set ControlURL.
	NewServer func() *tsnet.Server

	setupOnce sync.Once
	setupErr  error
	reload    sync.Mutex // serializes Reload, so the last load wins
	mu        sync.Mutex
	cfg       *Config
	nodes     map[string]*node                   // by state key
	logins    map[string]context.CancelCauseFunc // logins in progress, by state key
	sem       chan struct{}
	conns     sync.WaitGroup
	active    map[net.Conn]struct{}
	closing   bool
}

// DaemonSocket returns the path of the opb daemon socket:
// $XDG_RUNTIME_DIR/op-broker/opb.sock.
func DaemonSocket() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("XDG_RUNTIME_DIR must be set to an absolute path for the opb daemon socket")
	}
	return filepath.Join(dir, "op-broker", "opb.sock"), nil
}

// Listen creates the daemon socket, owner-only, in an owner-only directory.
// A lock file next to it, held until the listener is closed, keeps a second
// daemon from replacing the socket of a running one.
func Listen() (net.Listener, error) {
	path, err := DaemonSocket()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || !ownerOnly(fi) {
		return nil, fmt.Errorf("%s must be a directory owned by you with mode 0700", dir)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "opb.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another opb daemon is already listening on " + path)
	}
	// Holding the lock, any socket left at path is stale.
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			lock.Close()
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			lock.Close()
			return nil, err
		}
	}
	// The directory is owner-only, so the socket is never reachable by
	// others before this chmod.
	ln, err := net.Listen("unix", path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		lock.Close()
		return nil, err
	}
	return &lockedListener{ln, lock}, nil
}

// lockedListener releases the daemon lock when closed.
type lockedListener struct {
	net.Listener
	lock *os.File
}

func (l *lockedListener) Close() error {
	err := l.Listener.Close()
	l.lock.Close()
	return err
}

// Serve starts the nodes of enrolled contexts and serves ln until ctx ends.
// It then stops every node.
func (d *Daemon) Serve(ctx context.Context, ln net.Listener) error {
	if err := d.setup(); err != nil {
		return err
	}
	defer d.shutdown()
	if err := d.Reload(); err != nil {
		return err
	}

	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var err error
	for {
		var c net.Conn
		if c, err = ln.Accept(); err != nil {
			break
		}
		select {
		case d.sem <- struct{}{}:
		default:
			writeLine(c, daemonResponse{V: daemonVersion, Code: codeBusy})
			c.Close()
			continue
		}
		d.mu.Lock()
		d.active[c] = struct{}{}
		d.mu.Unlock()
		d.conns.Add(1)
		go func() {
			defer func() {
				d.mu.Lock()
				delete(d.active, c)
				d.mu.Unlock()
				<-d.sem
				d.conns.Done()
			}()
			d.handle(ctx, c.(*net.UnixConn))
		}()
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// shutdown stops every node and waits for every connection. It waits for a
// reload in progress to finish stopping the nodes it removed, and later
// reloads change nothing.
func (d *Daemon) shutdown() {
	d.reload.Lock()
	d.mu.Lock()
	d.closing = true
	nodes := d.nodes
	d.nodes = map[string]*node{}
	for c := range d.active {
		c.Close()
	}
	for _, cancel := range d.logins {
		cancel(context.Canceled)
	}
	d.mu.Unlock()
	d.reload.Unlock()
	for _, n := range nodes {
		n.stop()
	}
	// Handlers may be waiting to reload: wait for them without the lock.
	d.conns.Wait()
}

// setup prepares the daemon once, for Serve or a Reload that comes first.
func (d *Daemon) setup() error {
	d.setupOnce.Do(func() {
		for _, k := range nodeOverrides {
			if os.Getenv(k) != "" {
				d.setupErr = fmt.Errorf("unset %s before starting the opb daemon", k)
				return
			}
		}
		if d.NewServer == nil {
			d.NewServer = func() *tsnet.Server { return &tsnet.Server{} }
		}
		if d.Logf == nil {
			d.Logf = func(string, ...any) {}
		}
		// A disk snapshot can report Running with no peers before the first
		// live map arrives. Require a live map before checking identities.
		envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
		d.sem = make(chan struct{}, maxTunnels)
		d.nodes = map[string]*node{}
		d.logins = map[string]context.CancelCauseFunc{}
		d.active = map[net.Conn]struct{}{}
	})
	return d.setupErr
}

// currentLocked reports whether name still has the settings key in the
// configuration. d.mu must be held.
func (d *Daemon) currentLocked(name, key string) bool {
	c, ok := d.cfg.Contexts[name]
	return ok && c.TSNet != nil && stateKey(name, c) == key
}

// Reload rereads the configuration. It starts the nodes of enrolled
// private contexts and stops those of contexts that changed or are gone. A
// node is keyed by its settings, so a reload never points a running node at
// another broker.
func (d *Daemon) Reload() error {
	if err := d.setup(); err != nil {
		return err
	}
	d.reload.Lock()
	defer d.reload.Unlock()
	cfg, err := d.Load()
	if err != nil {
		return err
	}
	want := map[string]bool{}
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		return nil
	}
	d.cfg = cfg
	var stale []*node
	for name, c := range cfg.Contexts {
		if c.TSNet == nil {
			continue
		}
		key := stateKey(name, c)
		want[key] = true
		if d.nodes[key] == nil && d.logins[key] == nil {
			d.startLocked(name, c)
		}
	}
	for key, n := range d.nodes {
		if !want[key] {
			stale = append(stale, n)
			delete(d.nodes, key)
		}
	}
	for key, cancel := range d.logins {
		if !want[key] {
			cancel(errRemoved)
		}
	}
	d.mu.Unlock()
	for _, n := range stale {
		d.Logf("context %s: removed from configuration, stopping its node", n.name)
		n.stop()
	}
	return nil
}

// startLocked starts a node in the background. d.mu must be held.
func (d *Daemon) startLocked(name string, c Context) *node {
	n := newNode(name, c, d.NewServer())
	d.nodes[n.key] = n
	go func() {
		n.start(context.Background(), nil)
		switch {
		case n.err == nil:
			d.Logf("context %s: private node %s running", name, n.id)
		case errors.Is(n.err, errLogin):
			d.Logf("context %s: private node not enrolled or expired, waiting for opb node login", name)
		case errors.Is(n.err, context.Canceled):
		case errors.Is(n.err, errNodeFailed):
			d.Logf("context %s: private node failed to start, the next request retries after %v", name, retryAfter)
		default:
			d.Logf("context %s: private node failed: %v", name, n.err)
		}
	}()
	return n
}

// lookup returns the context a request names, if its key matches. It
// reloads the configuration once if not.
func (d *Daemon) lookup(req daemonRequest) (Context, bool) {
	for i := range 2 {
		d.mu.Lock()
		c, ok := d.cfg.Contexts[req.Context]
		d.mu.Unlock()
		if ok && c.TSNet != nil && stateKey(req.Context, c) == req.Key {
			return c, true
		}
		if i == 0 {
			if err := d.Reload(); err != nil {
				d.Logf("reloading configuration: %v", err)
				return Context{}, false
			}
		}
	}
	return Context{}, false
}

// running returns the started node of a context, starting it again if a
// previous attempt failed for a reason other than enrollment.
func (d *Daemon) running(ctx context.Context, name string, c Context) (*node, error) {
	key := stateKey(name, c)
	d.mu.Lock()
	if d.closing || d.logins[key] != nil {
		d.mu.Unlock()
		return nil, &DaemonError{Code: codeStarting}
	}
	// A reload may have removed the context since the request looked it up.
	if !d.currentLocked(name, key) {
		d.mu.Unlock()
		return nil, errRemoved
	}
	n := d.nodes[key]
	if n == nil {
		n = d.startLocked(name, c)
	} else {
		select {
		case <-n.ready:
			if n.err != nil && !errors.Is(n.err, errLogin) && !errors.Is(n.err, errLoggingRequired) && time.Since(n.done) > retryAfter {
				n = d.startLocked(name, c)
			}
		default:
		}
	}
	d.mu.Unlock()
	if err := n.wait(ctx, readyWait); err != nil {
		return nil, err
	}
	return n, nil
}

func (d *Daemon) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	if err := checkPeer(c); err != nil {
		d.Logf("rejected connection: %v", err)
		return
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	var req daemonRequest
	if err := readLine(c, &req); err != nil {
		writeLine(c, daemonResponse{V: daemonVersion, Code: codeBadRequest})
		return
	}
	c.SetDeadline(time.Time{})
	reply := func(r daemonResponse) error {
		r.V = daemonVersion
		return writeLine(c, r)
	}
	fail := func(err error) {
		var de *DaemonError
		if !errors.As(err, &de) {
			de = &DaemonError{Code: codeNodeFailed}
		}
		reply(daemonResponse{Code: de.Code})
	}
	if req.V != daemonVersion {
		fail(&DaemonError{Code: codeUnsupportedVersion})
		return
	}
	cfg, ok := d.lookup(req)
	if !ok {
		fail(&DaemonError{Code: codeUnknownContext})
		return
	}
	// The client sends nothing more until the final reply: a read returning
	// means it went away, so the request is abandoned.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		var b [1]byte
		if _, err := c.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			cancel()
		}
	}()
	// unwatch stops the watch before the stream goes to the broker.
	unwatch := func() bool {
		c.SetReadDeadline(time.Now())
		<-watched
		c.SetReadDeadline(time.Time{})
		return ctx.Err() == nil
	}
	switch req.Op {
	case opConnect:
		n, err := d.running(ctx, req.Context, cfg)
		if err != nil {
			fail(err)
			return
		}
		conn, err := n.dial(ctx)
		if err != nil {
			if ctx.Err() == nil {
				d.Logf("context %s: %v", req.Context, err)
			}
			fail(err)
			return
		}
		defer conn.Close()
		if !unwatch() || reply(daemonResponse{OK: true}) != nil {
			return
		}
		relay(ctx, c, conn)
	case opStatus:
		n, err := d.running(ctx, req.Context, cfg)
		if err == nil {
			_, err = n.self(ctx)
		}
		if err != nil {
			fail(err)
			return
		}
		reply(daemonResponse{OK: true, NodeID: n.id})
	case opLogin:
		ctx, cancel := context.WithTimeout(ctx, loginTimeout)
		defer cancel()
		id, err := d.login(ctx, req.Context, cfg, func(u string) error {
			return reply(daemonResponse{Event: eventAuthURL, URL: u})
		})
		if err != nil {
			var de *DaemonError
			switch {
			case errors.Is(err, errNodeFailed):
				// Tailscale's message may hold an authentication URL.
				d.Logf("context %s: login failed: the Tailscale backend reported an error", req.Context)
			case !errors.As(err, &de) && !errors.Is(err, context.Canceled):
				// Errors here come from opb, never from Tailscale's
				// backend, so they hold no authentication URL.
				d.Logf("context %s: login failed: %v", req.Context, err)
			}
			fail(err)
			return
		}
		reply(daemonResponse{OK: true, NodeID: id})
	default:
		fail(&DaemonError{Code: codeBadRequest})
	}
}

// login enrolls a context's node, or confirms a running one. It replaces a
// node that is not running, so that Tailscale presents a fresh URL. A
// reload that removes the context cancels it.
func (d *Daemon) login(ctx context.Context, name string, c Context, authURL func(string) error) (string, error) {
	key := stateKey(name, c)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	d.mu.Lock()
	if d.closing || d.logins[key] != nil {
		d.mu.Unlock()
		return "", &DaemonError{Code: codeBusy}
	}
	if !d.currentLocked(name, key) {
		d.mu.Unlock()
		return "", errRemoved
	}
	d.logins[key] = cancel
	old := d.nodes[key]
	delete(d.nodes, key)
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.logins, key)
		d.mu.Unlock()
	}()
	cause := func() error {
		if err := context.Cause(ctx); errors.Is(err, errRemoved) {
			return errRemoved
		}
		return ctx.Err()
	}

	// install makes n the context's node, unless the daemon is closing or
	// the context changed or went away meanwhile. A new enrollment is
	// recorded only then, so that a removed context is never enrolled.
	install := func(n *node, enroll bool) error {
		d.mu.Lock()
		err := error(nil)
		switch {
		case d.closing || !d.currentLocked(name, key):
			err = errRemoved
		case enroll && ctx.Err() != nil:
			// Canceled after start: the context may have been removed
			// and restored meanwhile, or the client went away.
			err = cause()
		case enroll:
			err = n.enroll()
		}
		if err == nil {
			d.nodes[key] = n
		}
		d.mu.Unlock()
		if err != nil {
			n.stop()
		}
		return err
	}
	if old != nil {
		// keep puts old back and returns err, or the install error.
		keep := func(id string, err error) (string, error) {
			if ierr := install(old, false); ierr != nil {
				return "", ierr
			}
			return id, err
		}
		werr := old.wait(ctx, readyWait)
		if ctx.Err() != nil {
			// The client went away: leave the node as it was.
			return keep("", cause())
		}
		if werr == nil {
			_, serr := old.self(ctx)
			switch {
			case ctx.Err() != nil:
				return keep("", cause())
			case serr == nil:
				return keep(old.id, nil)
			case errors.Is(serr, errNodeFailed):
				// A running node whose status is unknown: keep it.
				return keep("", serr)
			}
		}
		// Not running, failed to start or no longer enrolled: start over.
		old.stop()
	}
	n := newNode(name, c, d.NewServer())
	n.start(ctx, authURL)
	if n.err != nil {
		if ctx.Err() != nil {
			return "", cause()
		}
		return "", n.err
	}
	if err := install(n, true); err != nil {
		return "", err
	}
	d.Logf("context %s: private node %s enrolled", name, n.id)
	return n.id, nil
}

// checkPeer requires the other end of c to run as this user.
func checkPeer(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if int(cred.Uid) != os.Getuid() {
		return fmt.Errorf("peer runs as uid %d", cred.Uid)
	}
	return nil
}

// relay copies bytes both ways. It ends when both directions end, when
// either fails, relayDrain after one ends cleanly, or when ctx ends.
func relay(ctx context.Context, a, b net.Conn) {
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.Close(); b.Close() }) }
	defer closeBoth()
	defer context.AfterFunc(ctx, closeBoth)()
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		if _, err := io.Copy(dst, src); err != nil {
			closeBoth()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			closeBoth()
		}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	t := time.AfterFunc(relayDrain, closeBoth)
	defer t.Stop()
	<-done
}
