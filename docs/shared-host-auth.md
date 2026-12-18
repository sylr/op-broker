# Private Tailscale nodes on shared Linux hosts

Use this opt-in mode when Alice and Bob have separate Linux accounts on
one machine. Each runs `opb daemon` as a systemd user service. It keeps a
private [tsnet](https://tailscale.com/docs/features/tsnet) node running
for that user. `opb` sends its HTTPS requests through the daemon's socket.
The Mac broker identifies the node with Tailscale WhoIs on every request.
**Never grant the shared system node access.**

```text
Shared Linux host                                         Mac
  Alice's opb ─ socket ─ Alice's opb daemon  nAlice ── HTTPS ──┐
  Bob's opb   ─ socket ─ Bob's opb daemon    nBob   ── HTTPS ──┴─► op-broker  nBroker
  System node   nShared ── blocked
```

The daemon only relays bytes. TLS, the broker's certificate check and the
requests stay in `opb`, so the daemon never sees secrets. Before relaying,
the daemon checks the pinned broker in its live peer map. It then verifies
both ends of the connection and the broker's WhoIs identity. A command
costs one tailnet round trip, a TLS handshake and the broker's own time.
There is no node startup.

This feature is experimental. Use matching builds on both ends and test
with synthetic data first. Existing deployments without `private_nodes`
or `tsnet` keep their defaults. Private mode dedicates one broker instance
to HTTPS and exact node grants. Migrate ordinary clients or use a separate
broker with separate state and no shared-host grants.

## 1. Prepare the Mac

Follow the [Mac setup](../README.md#server-mac) for desktop integration
and account selection. Block network access to the broker before changing
an existing configuration. Remove grants covering the shared machine from
every broker and relay. Stop existing listeners and drain connections.

Enable MagicDNS and [tailnet HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates).
Choose a non-sensitive broker name because Certificate Transparency
publishes it. Start with this private configuration, replacing the account
UUID and the full DNS name. Use an owner-only regular file as described in
the [README](../README.md). Never put node keys in the config.

```yaml
hostname: op-broker
listen: ":8443"
private_nodes:
  server_name: op-broker.example.ts.net
  clients: []
op:
  accounts:
    work: XXXXXXXXXXXXXXXXXXXXXXXXXX
rules: []
```

Run `opbd` in a terminal to sign in, then install the LaunchAgent.
If the broker needs to sign in again without a terminal, the sign-in URL
goes to stderr, which is the LaunchAgent's stderr log. It never goes into
the audit log. When stderr is the audit log, the audit log only records
that the URL was withheld.
Verify the broker's own stable node ID and actual MagicDNS name in the
admin console. The Mac's system daemon has a separate identity. If the
name differs, update the config and restart. The broker obtains and
renews its certificate directly from its embedded Tailscale node. An
unavailable certificate or mismatched name prevents startup. Avoid
Tailscale Serve, Funnel and reverse proxies. WhoIs needs the caller's
original connection address.

## 2. Enroll each Linux user

Use this [client configuration](../README.md#configuration-file) in Alice's
account. Replace the server name and `nBroker` with the verified broker
values. In Bob's account use `opb-bob` for the hostname. The settings
below are public. The private key stays in each user's state directory.

```yaml
current_context: demo
contexts:
  demo:
    server: https://op-broker.example.ts.net:8443
    broker: node:nBroker
    account: work
    tsnet:
      hostname: opb-alice
```

Remove server, broker and allow-non-tailnet overrides from flags and the
environment, including for pinned bundles. Unset Tailscale auth keys,
OAuth and identity federation settings, forced login and custom control
URLs in the daemon's environment. The daemon refuses to start while any
of them is set.

Start the daemon as each user. The deb and rpm packages install
[`opb-daemon.service`](../contrib/systemd/opb-daemon.service) as a
systemd user unit. With another install method, copy it to
`~/.config/systemd/user/` and fix `ExecStart`.

```sh
systemctl --user enable --now opb-daemon
```

The daemon reads the same configuration file as `opb`. It listens on
`$XDG_RUNTIME_DIR/op-broker/opb.sock`, mode 0600 in a 0700 directory,
and serves only processes of the same user (`SO_PEERCRED`). For each
private context, the daemon's configuration must have the same name,
`server`, `broker` and `tsnet.hostname` as `opb`'s, or the request fails.
The account is chosen by `opb` and sent inside its HTTPS request, so it
does not need to match. Run the daemon with the same `--config` as
`opb`. After editing the
configuration, run `systemctl --user reload opb-daemon` (SIGHUP). The
daemon also rereads it when `opb` names a context it does not know.

The private node uses [Tailscale's standard logging settings](https://tailscale.com/docs/features/logging).
If your tailnet requires logging, leave `TS_NO_LOGS_NO_SUPPORT` unset or
set it to `false` in the daemon's environment. An explicit opt-out
is honored and prevents connection on those tailnets.

Tailscale's own log records sign-in URLs, on both the clients and the
broker. It buffers them in `tailscaled.log1.txt` and `tailscaled.log2.txt`
in the node's state directory, with mode 0600, and uploads them to
Tailscale unless logging is turned off. Turning logging off stops the
upload but not these files. `opb` and `opbd` cannot filter this log.
Treat the files like the node key, and remove them along with the
rest of a node's state.

Run both commands separately as each user.

```sh
opb --context demo node login
opb --context demo node status
```

Login asks the daemon to enroll the node. It displays a sign-in URL on
the controlling terminal when needed. The daemon relays the URL over the
socket and never logs it.
Both commands print the private node's stable ID to stdout. Confirm each ID
and owner independently in the tailnet admin console. Require two different
IDs, both distinct from the host's system node. Do not copy the ID from
the system daemon's `tailscale status`. Client nodes must be untagged.
[Tags replace user ownership](https://tailscale.com/docs/features/tags).
Both ends can share an owner. Different owners work with explicit grants.

The state directory is under `$XDG_STATE_HOME/op-broker` (default
`~/.local/state/op-broker`). Its name hashes the context name, HTTPS
origin, broker pin and client hostname. Changing any of these selects a
different directory and requires enrollment. Keep directories at 0700,
files at 0600 and state outside the Nix store, backups and source control.
Symlinks and unsafe permissions are rejected. The daemon takes an
exclusive lock on each node's state for as long as the node runs, so only
one daemon can use it. At startup it starts the node of every enrolled
context and waits for a live peer list from Tailscale before serving it.
A command that arrives while the node is still connecting waits up to 30
seconds, then fails with a message saying so. A command never creates
state or enrolls a node: only `node login` does.

When a command fails, the message names the cause:

| Message | Cause |
|---|---|
| opb daemon is not running | No daemon on the socket. Start the user service. |
| private node is not enrolled or its key expired | Run `opb node login` for this context. |
| private node is still connecting to Tailscale | The daemon has no live peer list yet. Check control-plane reachability. |
| opb daemon has no matching private context | The daemon runs with another configuration. |
| pinned broker not found in private Tailscale peers | Check the broker pin, its MagicDNS name and tailnet access. |
| private Tailscale peer verification failed | The connected peer is not the pinned broker. |

## 3. Grant one synthetic resource

Replace the Mac's empty client list with `clients: [nAlice, nBob]` using
the verified private IDs. Reload with SIGHUP. Check the audit log for
`config reloaded`. Allow only these two private nodes to reach the broker
on TCP 8443. Check all additive tailnet grants, including any default
allow-all rule. First confirm that both users see an empty Environment
list and are denied direct reads.

Create a synthetic [Environment](../README.md#1password-environments)
on the Mac and replace the empty rules list as follows. Substitute the
real test ID. This authorizes every current and future variable within it.

```yaml
rules:
  - principals: ["node:nAlice"]
    accounts: [work]
    environments: [aaaaaaaaaaaaaaaaaaaaaaaaaa]
```

Reload again. Each rule requires explicit accounts and exact enrolled
`node:` principals. User and tag principals are rejected. This applies to
field, item and Environment grants alike. Enrollment alone grants no resource.

To follow a naming convention, replace the `environments` line with
`environment_names: ["connectivity.*.sandbox.runtime"]`. The star can
span multiple dot-separated components. Review the [name grant risks](../README.md#1password-environments)
before enabling automatic access to newly created or renamed Environments.
The client still reads by ID.

Run the following as both users. Be ready to approve on the Mac. The
second command sends plaintext to the client and discards stdout.

```sh
opb --context demo environment list --format=json
opb --context demo environment secret list aaaaaaaaaaaaaaaaaaaaaaaaaa --reveal --format=json >/dev/null
```

Alice should see only the granted ID and name and exit 0 on the read.
Bob should see `[]` and exit 2 on the read. A network failure does not
establish policy denial. Verify the two private identities in the audit
log. Confirm the system node cannot connect.

## Revocation and trust boundary

- Replace the rules with `rules: []`, reload and repeat the checks. The
  next request uses the new enrollment list and rules together, including
  on reused connections. Invalid reloads preserve the previous policy.
  Restart for changes to mode, listener, broker name, state path or accounts.
- For a lost key, block and revoke the node in Tailscale. Remove its ID
  and all dependent grants together. Confirm reload and denial. Operations
  already authorized can finish. Stop the broker to interrupt them. Rotate
  exposed values. Revocation cannot recall copies already read.
- Tailscale manages key rotation. After expiry use `node login` again and
  verify the ID. Login replaces a node that is not running. A new node needs a new enrollment. For planned replacement
  enroll and verify the replacement first, transfer the grant, revoke the
  old node and remove its state. Before downgrading, block network access
  and remove all shared-host grants. Older binaries reject the new config.
- The daemon checks the pinned peer in its node's network map and verifies
  the connected addresses and WhoIs identity. `opb` verifies the server
  certificate. Neither retries through the system daemon, a proxy,
  redirects or HTTP. Removing a context from the configuration stops its
  node at the next reload. A reload never moves a running node to
  another broker, because a node is keyed by its context's settings.
  Only the private HTTPS API under `/private/v1/` serves resources.
- Trust the Linux administrator, Tailscale control plane and broker.
  WhoIs identifies a node key. A username, public ID or request header
  cannot establish possession. Root, another process running as the same
  user, compromised clients and intentional sharing are outside this
  guarantee. Any process of that user can use the daemon's socket, as it
  could read the node's state. Copied state can impersonate a node from another machine.
  The broker cannot verify physical host identity or detect an operator
  enrolling a shared node by mistake.
