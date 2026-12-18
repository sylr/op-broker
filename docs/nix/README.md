# Read a 1Password Environment from Linux with Home Manager

Use a Mac signed in to 1Password and a Linux client on the same tailnet.
Choose one setup for a fresh broker. Both start with an empty policy.
The 1Password session stays on the Mac. Anyone authorized to read an
Environment can keep a copy of every value returned to Linux.

| Linux client | Mac configuration | Home Manager module | Allowed source |
| --- | --- | --- | --- |
| Shared by Alice and Bob | [opbd-private.yaml](opbd-private.yaml) | [private-nodes.nix](private-nodes.nix) | Each user's private node over HTTPS on TCP 8443 |
| Trusted single-user device | [opbd.yaml](opbd.yaml) | [op-broker.nix](op-broker.nix) | System node over HTTP inside Tailscale on TCP 80 |

On a shared host, **never grant the system node access**. Every local user
could use that grant. The experimental [private node mode](../shared-host-auth.md)
requires separate Linux accounts and a trusted administrator. Before migrating,
block access, stop old listeners and remove any grants covering the shared
host or a relay reachable from it.

## Build matching binaries

Run these commands from the same reviewed checkout on both machines with
Nix flakes enabled. Use a user-owned bin directory and keep it on your PATH.

```sh
nix develop --command make build
mkdir -p "$HOME/.local/bin"
install -m 755 bin/opb "$HOME/.local/bin/opb"
if [ "$(uname -s)" = Darwin ]; then
  install -m 755 bin/opbd "$HOME/.local/bin/opbd"
fi
export PATH="$HOME/.local/bin:$PATH"
opb environment secret list --help
opb node login --help
```

The repository flake provides development shells. For released builds,
check `nix eval --raw github:sylr/nur-packages#op-broker.version` and use
the [NUR install instructions](../../README.md#install) once the package
includes both commands. Version 0.2.0 lacks both. Use the stable profile
path to `opbd` when installing a packaged LaunchAgent.

## Two-machine checklist

### 1. Prepare the Mac

Enable [1Password CLI integration](https://www.1password.dev/cli/app-integration)
in the desktop app. Use a CLI supporting [Environment reads](../../README.md#1password-environments)
(target 2.43.0). Create a test Environment named `demo.example.sandbox.runtime`
with just one concealed variable, `DEMO_CHECK`, set to `example-only`.

```sh
command -v op
op --version
op account list
op account get --account my.1password.com
op environment list --account XXXXXXXXXXXXXXXXXXXXXXXXXX --format=json
```

Use your sign-in address with `account get`. Replace the Xs with the account
UUID it returns. The ID in `account list` identifies the user. Record the test
Environment ID for use in place of `aaaaaaaaaaaaaaaaaaaaaaaaaa` below.

Keep broker access blocked in the tailnet policy during setup. Enable
MagicDNS and, for private nodes, [tailnet HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates).
Choose a hostname you can disclose because the certificate name appears in
Certificate Transparency logs.

Run this once as the Mac desktop user. For a single-user client change
the source file to `docs/nix/opbd.yaml`. The command refuses to overwrite
an existing configuration.

```sh
(
  set -euC
  umask 077
  dir="$HOME/Library/Application Support/op-broker"
  mkdir -p "$dir"
  test ! -L "$dir"
  chmod 700 "$dir"
  test ! -e "$dir/config.yaml"
  test ! -L "$dir/config.yaml"
  cat docs/nix/opbd-private.yaml > "$dir/config.yaml"
)
```

Edit the local file. Set `op.path` to the absolute CLI path, `work` to the
account UUID and, in private mode, `server_name` to the full broker DNS name.
Keep it a regular file owned by you with mode 0600. Keep broker state in
the default local `tsnet` directory alongside it, outside the Nix store.

Run `opbd` in a terminal and sign in as yourself. In the Tailscale admin
console verify the untagged **broker** node's owner, stable ID, IP and DNS
name separately from the Mac's system node. Correct any name mismatch
and restart. Stop the foreground broker with Ctrl-C, then install the
[LaunchAgent](../../README.md#server-mac) in your GUI session.

```sh
"$HOME/.local/bin/opbd" agent install -opbd "$HOME/.local/bin/opbd"
```

### 2. Configure Linux

Install Bash and `jq`. The single-user setup also needs a signed-in
Tailscale system daemon. Copy the chosen module alongside each user's
`home.nix`. Replace `op-broker.example.ts.net` and `nBroker` with the
verified broker name and stable ID. For shared Linux, adjust the username
mapping and assign distinct hostnames. Add the module to the existing
`imports` list. If you use a Git-backed flake, add the module to Git.
Run `home-manager switch` as each user.

```nix
imports = [ ./private-nodes.nix ];
```

Use `./op-broker.nix` for the single-user device. The module manages
`$XDG_CONFIG_HOME/op-broker/opb.yaml` (default `~/.config/op-broker/opb.yaml`).
Keep all credentials and mutable state out of Nix. Use a clean shell
without `OPB_*` overrides or Tailscale login settings.

**Shared Linux** — Run these commands in each user's own terminal.

```sh
opb context show demo
opb --context demo node login
opb --context demo node status
```

Verify each untagged node's owner, stable ID and IP independently in the
admin console. Require two different IDs, both distinct from the system
node. Ownership can match the broker's. Keep [private state](../shared-host-auth.md#2-enroll-each-linux-user)
under each user's own `$XDG_STATE_HOME` (default `~/.local/state`).
On the Mac, set `private_nodes.clients` to `[nAlice, nBob]` using those IDs.

**Single-user Linux** — Skip private enrollment. Verify the system node's
ID with `tailscale status --json | jq -r '.Self.ID'` and the admin console.
Use it for `nAlice` below.

### 3. Check access before granting a read

After each change to enrollment or rules, reload on the Mac and confirm
`config reloaded` in `~/Library/Logs/op-broker.log`.

```sh
launchctl kill HUP "gui/$(id -u)/com.sylr.op-broker"
```

With `rules: []`, allow just the verified client IPs to reach the broker.
Merge this example into your [tailnet policy](https://tailscale.com/docs/features/access-control/grants/grants-explained)
using actual Tailscale IPs. For single-user Linux, use only its system IP
as the source and change the port to `tcp:80`. Grants are additive. Check
for broader rules, including default allow-all access.

```json
{
  "hosts": {
    "alice-client": "100.64.0.10",
    "bob-client": "100.64.0.11",
    "op-broker": "100.64.0.12"
  },
  "grants": [
    { "src": ["alice-client", "bob-client"], "dst": ["op-broker"], "ip": ["tcp:8443"] }
  ]
}
```

Confirm the shared system node cannot connect. From the repository root,
run this as each Linux user. [check.sh](check.sh) requires an empty
inventory and exit 2 on a direct read. A network error fails the check.

```sh
bash docs/nix/check.sh deny aaaaaaaaaaaaaaaaaaaaaaaaaa
```

### 4. Grant one Environment and revoke it

Replace `rules: []` on the Mac with the following rule, substituting Alice's
stable ID and the test Environment ID. Reload. This grants access to
**every current and future variable** in that Environment.

```yaml
rules:
  - principals: ["node:nAlice"]
    accounts: [work]
    environments: [aaaaaaaaaaaaaaaaaaaaaaaaaa]
```

As Alice (or the sole user), list metadata and verify the test data. Keep
the Mac awake and approve the first request in 1Password. Approval can
expire after inactivity or locking. The Mac account also needs permission
to list and read the Environment.

```sh
opb --context demo --account work environment list --format=json
bash docs/nix/check.sh allow aaaaaaaaaaaaaaaaaaaaaaaaaa
```

Expect only the test ID and name, then `Synthetic Environment verified.`
The script pipes plaintext to `jq` without printing values. Use only test
data. On shared Linux, repeat the denial check as Bob. Verify the node
IDs and decisions in the [audit log](../../README.md#audit-log).

Restore `rules: []`, reload and repeat the denial check as each user.
For rollback, block network access, run `opbd agent uninstall`, remove
the module import and switch Home Manager again. Revoke retired nodes in
Tailscale. Follow the [revocation steps](../shared-host-auth.md#revocation-and-trust-boundary)
before reverting to older binaries.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Unknown command | Check `command -v opb`, the LaunchAgent path and the Mac's `op --version`. |
| Unknown account (exit 4) or missing ID | Confirm the `work` UUID, desktop permissions and ID with the Mac commands. A recreated Environment has a new ID. Restart after account changes. |
| Approval failed (exit 3) | Check the Mac GUI session, app lock and prompt timeout. |
| Invalid identity or TLS failure | Recheck the broker pin, DNS name, certificate and private node enrollment. Keep HTTPS and peer verification enabled. |
| Permission error | Check Mac config ownership, file mode and symlinks. Private Linux state needs 0700 directories and 0600 files. |
| Stale grants | A rejected reload preserves the last valid policy. Check the log, fix the file and reload. Restart for listener or mode changes. |
