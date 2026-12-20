# RU-YT v2.1.0-rc.1

Selective WireGuard egress for YouTube, curated ad-related domains and speed tests.
Other traffic follows its original Xray rules. Routing ads through another
country is not the same as blocking them; ad-free behavior is not guaranteed.

## Install on Debian or Ubuntu

Run as root, on **both** Russia and the destination/PasarGuard panel host:

```bash
T=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/Cafe33/ruyt/main/v2.1/install.sh -o "$T" && bash "$T" && rm -f "$T" && ruyt
```

The installer validates the SHA256 manifest, then selects the available matching
native launcher, or the CPU-independent executable Python archive. Python 3 is
a runtime dependency for **both**. The amd64 ELF launcher was built and smoke
tested locally. The portable archive also runs on ARM64 with Python 3; native
ARM64 build requires a cross compiler (build.sh supports it). This installation
never changes the existing /var/lib/ruyt state, WireGuard peers or panel records.
No DNS or provider firewall settings are changed by the installer.

## Menus

- Russia: 1) new single code; 2) list peers with endpoint, handshake and traffic;
  3) revoke one; 4) remove Russia service; 5) upgrade MTU; 6) PasarGuard Mass
  Connect; 7/8) re-display/forget new single code.
- Destination: 1) import single code (3x-ui and dedicated PasarGuard);
  2) status; 3) remove; 4) categories; 5) PasarGuard Mass Connect.
- Existing integrations and successful earlier pilot journals remain compatible.

## PasarGuard multi-node workflow

Before editing live settings, confirm a tested database backup and a suitable
maintenance window. This release's **single local pilot succeeded on the user's
actual panel**, but multi-version batch operation has only offline tests so far.
It remains a release candidate.

1. On panel: destination -> 5 -> 1 (preflight). If needed, create a local pilot
   (2); paste a fresh unused Russia code and test actual video playback and
   Russia WireGuard transfer. Confirm successful pilot (3). An already applied
   RC pilot is reused; do **not** make a duplicate.
2. On panel: 4 (generate group request). Copy to Russia.
3. On Russia: Russia -> 6 -> 1. Paste request; Russia endpoint is excluded
   automatically, as is already-tested pilot. Each eligible connected node
   gets a unique peer/key/tunnel IP. Group request/response use v2 prefixes;
   use this same release on both servers.
4. On panel: destination -> 5 -> 6. Paste group code. Preview Stage 1 and
   confirm. This applies verified-version targets and **one representative
   of each other reported Xray version**, not the entire roster at once.
5. Check every Stage 1 node with a real VPN client and observe handshakes
   and traffic on Russia. Panel -> 7 only after every one succeeds. The remaining
   nodes receive their separate cloned Cores using the same bundle.
6. Verify all remaining nodes; confirm final checks (8). Status (9).
   Remove a single managed node (10) or rollback one operation (11);
   separately revoke the displayed peer name in Russia's menu.

No credentials or destination IP entry needed. The source endpoint is detected
on Russia during initialization; an ambiguous source match is refused. Offline/
disabled nodes, unknown versions and incomplete core records are not changed.
The original shared Core, user/inbound tags, and Russia node stay unchanged;
all target clones use a different key. Existing routing precedence is preserved.
Each clone transaction validates that node metadata and original Core have not
changed since preview. Existing manual changes to a managed clone prevent automatic
destructive rollback. Panel restart can reconnect management sessions; the local
pilot Node restarts too. Xray test via stdin does not edit running config; remote
versions must still be verified through actual traffic.

PasarGuard supported only for a recognized PostgreSQL schema, uniquely recognized
official local panel and node containers, no shared cache/NATS, single worker.
Incompatible deployments require the supported authenticated API or an explicitly
authorized alternate integration. Never disable NATS just to run this utility.

Secret group codes and single destination codes must not be shared. New single
codes are stored in root-owned mode-0600 recovery files; batch codes likewise.
Use menu options to forget recovery copies when no longer needed. Backups and
journals in /var/lib/ruyt include sensitive credentials, protect them. Peer
revocation does not automatically remove matching panel integration.

## Build and tests

```bash
python3 -m unittest -v test_ruyt test_pg_mass
bash build.sh
```

build.sh creates the portable archive plus native launchers for installed
compilers (gcc, aarch64-linux-gnu-gcc, x86_64-linux-gnu-gcc). The native binary
is a launcher for embedded Python, not a fully native WireGuard implementation.
See test-results.txt for offline tests. Do not treat offline tests as proof
that all real nodes are already connected.
