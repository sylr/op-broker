# Proposal for private Tailscale nodes on shared Linux hosts

**Design review only.** Keep shared machines blocked today. This proposal
adds a private [tsnet](https://tailscale.com/docs/features/tsnet) client
to `opb`. Each developer signs in once per broker context. The Mac keeps
its existing `op-broker` node and authorizes exact client node IDs.

```text
Shared Linux host                            Mac
  Alice's opb   nAlice  ── HTTPS ────────┐
  Bob's opb     nBob    ── HTTPS ────────┴─► op-broker  nBroker
  System node   nShared ── blocked
```

## Trust boundary

Today Alice and Bob can send requests from the same system node. WhoIs
identifies the device. Any process using that node can exercise its grants,
even while desktop approval is cached. Private configuration, a hostname,
a local UID and forwarded headers cannot distinguish the callers remotely.

In the proposed mode each Linux user controls a separate node key. Tailscale
authenticates the peer and the broker checks its stable ID. A public node ID
alone cannot open the connection as that peer. The Linux kernel must isolate
each user's state and network access. Trust the OS administrators, Tailscale
control plane and broker. Root, another process running as Alice, a compromised
client and deliberate sharing of keys or values are outside this guarantee.
A copied state directory could impersonate Alice from another host. This
design provides no independent proof of the underlying physical machine.

Use untagged nodes owned by each developer. Alice can own both ends.
Different owners also work when tailnet policy permits the connection and
the client pins the broker. [Tags replace user ownership](https://tailscale.com/docs/features/tags).
Never derive a grant from a node name, a tag spelling or its creator.

## Proposed public configuration

Opt one broker instance into private nodes. Keep ordinary deployments
unchanged when `private_nodes` is absent. In this mode replace HTTP with
direct HTTPS on the configured port and serve only the private API. This
avoids a second route to the same grants. Ordinary clients must migrate or
use a separate broker with separate state and no shared-host grants.

```yaml
hostname: op-broker
listen: ":8443"
private_nodes:
  server_name: op-broker.example.ts.net
  clients: [nAlice, nBob]
op:
  accounts:
    work: XXXXXXXXXXXXXXXXXXXXXXXXXX
rules:
  - principals: ["node:nAlice"]
    accounts: [work]
    read: ["op://Demo/A/token"]
  - principals: ["node:nBob"]
    accounts: [work]
    read: ["op://Demo/B/token"]
```

The client list records the private nodes the administrator has verified.
Allow an empty list with no grants. Reject missing or duplicate IDs, any
user or tag principal, and any node outside the list. Require explicit
accounts. Never enroll the system node. The broker cannot tell whether an
operator mistakenly enrolled shared state. Check enrollment out of band.

Alice's proposed client context follows. Bob uses his own home directory,
a different node name and the same broker pin. These settings are public.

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

Both current strict loaders reject their respective examples. Do not remove
unknown keys to make them load. Require a fully qualified HTTPS origin, an
exact broker node pin and a valid client hostname. Reject insecure settings
and server or broker overrides from flags or the environment. Apply the same
checks to bundle contexts. Keep account selection and all read commands
unchanged.

## Enrollment and connection

1. Run the proposed `opb --context demo node login` interactively. Create
   a private directory under `$XDG_STATE_HOME/op-broker` (default
   `~/.local/state/op-broker`), scoped to the context name, origin and broker
   pin. Refuse unsafe path components, symlinks, foreign ownership and loose
   permissions. Use 0700 directories, 0600 regular files and umask 077.
   Keep state out of Nix, backups, argv, logs and source control.
2. Use interactive Tailscale enrollment. Show the sign-in URL only to the
   user on their terminal. Never consume a shared auth key or inherit
   automatic credentials. Report the resulting stable node ID with
   `opb --context demo node status`. Compare it with the tailnet admin
   console and confirm ownership with the user before granting access.
3. For each command take an exclusive, bounded lock on that state, start
   the private node in process and close it before releasing the lock.
   This serializes commands in a context and incurs startup latency. Expose
   no local proxy, shared socket or host route. Missing, changed, expired
   or logged-out state must stop reads until explicit enrollment succeeds.
   Completion and local config inspection must never sign in.
4. Use this same node's peer map, `Dial` and `LocalClient.WhoIs`. Require
   the actual connected address to identify the pinned node before sending
   a request. Verify the server chain against system roots and the full URL
   name. No system daemon, proxy, redirects, plaintext retry or alternate
   context on failure. Use a distinct API prefix such as `/private/v1/`
   so unsupported servers fail closed.
5. On the Mac wrap the broker's own `tsnet.Server.Listen` with Go TLS.
   Restrict SNI to the configured certificate name advertised by that node.
   Use [Tailscale-managed certificates](https://tailscale.com/docs/how-to/set-up-https-certificates)
   through its LocalClient.GetCertificate. Enable MagicDNS and tailnet
   HTTPS. Choose a non-sensitive name because Certificate Transparency
   publishes it. Fail closed if issuance or renewal fails and no valid
   certificate remains. Avoid reverse proxies, including Tailscale Serve,
   because the broker needs the original connection address for WhoIs.
6. On every request, including keep-alive and resumed TLS, use the broker's
   WhoIs on the connected peer and one immutable policy snapshot. Reject
   missing, tagged and unenrolled peers before resource lookup. Require
   exact node, account and resource in one rule. Check all batch members
   before executing. Apply to fields, items and any Environment routes.
   An enrolled node without Environment grants sees `[]`. Unauthorized reads
   and failed authentication start zero subprocesses. Preserve HTTP guards,
   limits, queueing and sanitized audit events.

## Rollout, revocation and rollback

- Block the system node and private nodes first. Remove overlapping grants
  across every broker and relay. Drain existing connections. Verify successful
  reloads. Enable private mode with no grants and restart. Permit only the
  verified private clients to reach TCP 8443. Prove denial before granting
  synthetic resources. Tailnet grants are additive.
- Reload the registry and rules together on SIGHUP. A rejected change keeps
  the previous policy. Restart for mode, listener, name or account changes.
  On loss, block the node, revoke it in Tailscale, remove its enrollment and
  grants, then verify the next request fails. An authorized operation may
  finish. Stop the broker for immediate interruption and rotate exposed values.
- Tailscale manages node keys. Recheck the stable ID after reauthentication.
  For replacement, enroll and verify a fresh node, transfer the grant, revoke
  the old node and remove old state. A new ID never inherits grants by name.
  For rollback, block network access and remove all shared-host grants before
  restoring previous software. Keep the system node denied.

## Evidence and acceptance plan

A Linux experiment ran a broker and two private clients against local
Tailscale test control, DERP and STUN servers. Separate processes under
different mapped UIDs could open only their own node state. Both directions
verified distinct peers using WhoIs. Alice retained her ID after restart.
With an exact grant for Alice, Bob saw an empty Environment list and HTTP
403 on direct read. Revoking the grant denied Alice's next read on the same
connection. Results held with common and different Tailscale owners.

The experiment used a custom dialer, a synthetic server certificate, the
Environment branch's existing routes and a fake CLI. It did not implement
the proposed mode. Before shipping, run the real binaries with the race
detector, isolated control and TLS fixtures and a counting fake `op`.

| Exercise | Required result |
| --- | --- |
| Two Linux users, disjoint grants, same or different owners | Verify IDs both ways. Each user sees only their own resources. Cross-reads by exact ID, wrong accounts and mixed batches fail. |
| Copy public config, spoof headers, use the system node, old routes, proxies, redirects or overrides | No access or automatic fallback. Test every route and bundle. |
| Unsafe state, symlinks, lock contention, copied hostname, logout, key expiry, restart or re-registration | No cross-user access to state or network path. No implicit enrollment. A changed ID requires approval. |
| Wrong peer, untrusted or expired TLS, wrong DNS name, unsupported server | No resource request reaches an unverified broker. |
| Broad principals, invalid configs, concurrent reload, rotation and revocation | Invalid changes preserve policy. New requests on reused and resumed connections honor revocation. Other grants survive. |
| Old clients and new YAML, old servers, ordinary devices and audit sentinels | Old loaders reject private mode. Ordinary deployments still work. Only successful reads contain the sentinel. |

**For maintainer review.** Is a private node per developer and broker
context acceptable, including the registration cost, serialized startup
and dedicated HTTPS mode? This avoids a separate client CA, certificate
distribution and client certificate renewal. It requires operators to
manage Tailscale registrations and protect persistent node state.
