package main

import (
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/sylr/op-broker/internal/client"
)

const daemonLong = `daemon keeps the private Tailscale node of every tsnet context running, so
that opb commands on those contexts connect without starting a node. Linux
only. Run it as a systemd user service (contrib/systemd/opb-daemon.service).

It listens on $XDG_RUNTIME_DIR/op-broker/opb.sock and serves only processes
of the same user. For each connection it checks the pinned broker in its live
peer map, dials it and verifies the connection, then relays bytes: TLS and
the requests stay in opb, and the daemon never sees secrets.

Nodes of enrolled contexts start with the daemon. opb node login enrolls a
context through it. SIGHUP rereads the configuration: contexts that changed
or are gone have their node stopped. The daemon also rereads it when opb
names a context it does not know. Authentication URLs are never logged.`

// daemonLoader returns a function that rereads the configuration file each
// time, resolved as on the first load: a default file that goes missing is
// an empty configuration, as it is for opb.
func daemonLoader(g *globals) func() (*client.Config, error) {
	var mu sync.Mutex
	path := g.configPath
	return func() (*client.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		// loadConfig records the resolved path, which would make the
		// default file look explicit on the next load.
		g.configPath, g.cfg = path, nil
		return g.config()
	}
}

func newDaemonCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:     "daemon",
		Short:   "Run the private node daemon (Linux)",
		Long:    daemonLong,
		GroupID: "config",
		Args:    usageArgs(cobra.NoArgs), ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := log.New(os.Stderr, "", 0)
			d := &client.Daemon{Load: daemonLoader(g), Logf: logger.Printf}
			ln, err := client.Listen()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM)
			defer stop()
			hup := make(chan os.Signal, 1)
			signal.Notify(hup, syscall.SIGHUP)
			defer signal.Stop(hup)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-hup:
						if err := d.Reload(); err != nil {
							logger.Printf("reload failed, keeping the previous configuration: %v", err)
						} else {
							logger.Printf("configuration reloaded")
						}
					}
				}
			}()
			logger.Printf("listening on %s", ln.Addr())
			return d.Serve(ctx, ln)
		},
	}
}
