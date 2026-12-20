# PasarGuard staged multi-node connector (experimental RC)

This is an optional companion to RU-YT v2. It does **not** replace the existing
RU-YT binary, nor does it redirect all internet traffic. It adds the existing
curated YouTube, advertising and speed-test domain routes to individually
cloned Xray Cores for eligible nodes. Matching earlier rules may take
precedence. Neither ad-free playback nor full advertising coverage is promised.

## Compatibility and safety

- Requires authorized root shell access on the panel host and the Russia
  WireGuard host. No panel username/password is requested.
- Requires exactly one running official panel and local node container,
  PostgreSQL, a recognized schema, and verified single-worker/no-NATS operation.
  If these checks fail, no live database modifications are attempted.
  Use an authorized supported panel API for incompatible installations; do not
  turn off production NATS just to run this script.
- Pilot first. The original Core and inbound tags remain unchanged. Clone
  per target, use one distinct WireGuard peer and tunnel address per target.
- **Experimental:** local logic tests pass; real database transactions and
  runtime deployment have not yet been validated on the user's installation.
  Take a tested database backup and schedule maintenance before pilot/apply.
  Both apply and rollback can briefly reconnect panel management sessions.
  A database check alone does not establish that the node is serving the
  updated Xray configuration.
- Local candidate validation uses the installed local Xray executable.
  Remote candidates must report the same Xray version as the confirmed pilot;
  disabled, offline, version-mismatched, or ambiguous nodes are skipped.
  A remote node may still fail at runtime. Verify each node after applying.

## Commands

On the PasarGuard host:

```sh
python3 pg_mass.py preflight
```

This checks local discovery, the supported schema/cache mode, and the original
Xray template without writing to the database or restarting services.

Only after preflight passes and a tested backup is available:

```sh
python3 pg_mass.py pilot
```

Generate a fresh unused single-destination code in the Russia RU-YT menu.
Paste it at the prompt. After actual playback and the Russia `wg show ruyt0`
handshake/traffic have been checked, run `python3 pg_mass.py confirm-pilot`.

On the panel host, `python3 pg_mass.py request` produces one inventory request
code. On Russia, run `python3 pg_mass.py issue` and paste it. The script
excludes the exact configured Russia endpoint and already-tested pilot
automatically. Return the resulting group code to the panel
`python3 pg_mass.py apply`. Preview the targets, then confirm. All eligible
separate Core clones are provisioned in one transaction. Verify playback and
WireGuard activity for each node individually.

`status` displays assignments and peer names. `remove` restores one node,
`rollback` restores one pilot or batch operation. Russia peers need separate
revocation through the original RU-YT menu. Never delete the original shared
Core. If a clone was externally edited/shared, automatic rollback refuses.

`show-request` and `show-bundle` re-display recorded codes. Group codes contain
private keys; never share them publicly or paste them in chat. Issued bundles
are stored root-only in /var/lib/ruyt for recovery. Once the panel has applied
the code, use `forget-bundle` on Russia to remove the recovery bundle (peers
remain active). Local journals contain Xray configurations and private keys:
protect them as sensitive backups. Offline tests: `python3 -m unittest -v
test_pg_mass` in the repository.
