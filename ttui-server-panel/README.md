# TTUI Server Panel

Independent Go implementation of the TrustTunnel server panel. Development builds expose administrative HTTP on loopback. The verified workflow creates Inbounds and clients from the web interface, starts and checks native endpoints, and exports native `tt://` links.

## Development

### Install a local build on Linux

On a Debian or Ubuntu host running systemd, keep the installer, the matching panel archive, and its checksum together. The installer uses `curl`, `iproute2`, `xz-utils`, and standard system tools. Obtain these files from a trusted build.

```sh
sudo bash scripts/install.sh /absolute/path/to/ttui-linux-amd64.tar.xz
```

The installer downloads the pinned Endpoint, verifies its SHA-256 digest, picks an available administration port and starts a dedicated unprivileged systemd service. It prints the initial credentials and an SSH forwarding command. The initial HTTP listener is local to the server. The sign-in file is restricted to root in `/etc/ttui-server-panel/sign-in`. A repeated install starts the existing service and preserves state. Use AMD64 for the current runtime test coverage.

Use Go 1.25 or newer and the Linux TrustTunnel Endpoint v1.3.1 binary.

```sh
go run . init
go run . serve -endpoint /absolute/path/to/trusttunnel_endpoint
```

Open `http://127.0.0.1:8080` and use the credentials printed during initialization. Keep the state directory private. The Inbound binds after its first enabled client is added. A separate Endpoint is run for every active Inbound. Startup checks use the actual port, SNI, certificate and HTTP/2 ALPN. Changes to a client can restart its own Inbound.

Change the administrator password in **Settings** using the current password. A successful change signs out every browser session. The initial sign-in file is a bootstrap record and contains the original credential.

Enable **Settings → Two-factor authentication** by adding the generated setup key to a time-based authenticator and confirming a six-digit code. Enabling or disabling it signs out browser sessions. Used codes cannot be reused, including across restarts.

**Settings → IP allowlist** accepts IPv4 and IPv6 addresses and CIDR networks. It applies to administrator sign-in, sessions and API access. It checks the directly connected peer address and ignores forwarding headers. An empty list disables filtering. The current connection must remain allowed when saving or restoring settings from the browser.

If you lose the password on a systemd installation, run these commands on the server. The reset command prints the new password once. Run it as the service user to preserve file ownership.

```sh
sudo systemctl stop ttui-server-panel
sudo -u ttui-server-panel ttui reset-password -state /var/lib/ttui-server-panel
sudo systemctl start ttui-server-panel
```

The local reset also clears two-factor authentication and the IP allowlist so a lost authenticator or a network lockout can be recovered. It leaves VPN settings and API tokens intact.

### Local backups

Stop the panel before creating a consistent backup. Keep the archive private: it contains client credentials, private keys, state and traffic counters. The SHA-256 digest detects corruption. Store the file in a trusted location.

```sh
ttui backup -state /path/to/stopped-state -archive /private/path/panel.backup
ttui verify-backup -archive /private/path/panel.backup
ttui restore-backup -state /path/to/new-state -archive /private/path/panel.backup
```

Restore requires a destination that does not exist, so the current state remains available for rollback. Start the panel with `serve -state /path/to/new-state` and its usual Endpoint and listener arguments. The archive covers panel-managed Inbound certificates. Keep any external administrative TLS files and systemd configuration separately.

**Overview → Backups** creates a snapshot while the panel is running, using the latest available traffic sample. The page supports download, import, integrity verification, deletion and restore. Before a restore the panel saves a recovery copy. It activates the restored state only after the configured Endpoints pass their startup checks. Restore can interrupt VPN connections and signs out all browser sessions. The administrator credentials and API tokens from the selected archive become active.

**Overview → Diagnostics** checks local Inbound process state, TLS verification and HTTP/2 negotiation. It displays certificate expiry and flags certificates with fewer than 30 days remaining. Its TLS probe reaches the local listener.

Set **Automatic backups** to Daily or Weekly to create snapshots every 24 hours or seven days. The next deadline is persisted and shown in UTC. After downtime the scheduler creates one overdue backup and schedules the next one from that run.

Serve with an existing certificate using `serve -listen <IP>:<port> -tls-cert <chain.pem> -tls-key <key.pem>` and the same Endpoint argument. Use a certificate valid for the name or IP that administrators open. Run the panel as an unprivileged user with a private state directory.

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ttui .
bash scripts/test-native.sh
bash scripts/build-release.sh
```

The native smoke test requires Linux AMD64, `curl`, `ip`, `unshare` and `sudo`. It downloads verified upstream assets and tests the real Endpoint and Client in an isolated network namespace. The release builder writes archives and checksums for both architectures and leaves publication to a separate action.

## Architecture

Go's standard library covers HTTP, sessions, PBKDF2-SHA256, TLS, templates, file I/O and process management. HTML, CSS and JavaScript are embedded in the executable. Production Go dependencies beyond the standard library: **0**. Python would keep the source compact but would retain a runtime dependency. Rust could also ship a single binary but would require web and TLS dependencies or more integration code. The state is a single private, atomically replaced JSON document. It keeps the write path simple for a single admin process. Reassess storage after measuring actual concurrency and metrics retention.

The panel renders native TOML into private per-process directories. Each Inbound has its own certificate bundle and credentials. IP-only Inbounds use a stable DNS label under `.invalid` for SNI and keep the public IP in the endpoint address field. A private, per-Inbound CA signs its server certificate. Its signing key is discarded after issuance. The built-in exporter adds trust material to the native link. The release of the Client tested here rejected a basic self-signed server certificate during TLS verification, so the implemented path uses the signed bundle. A new runtime is checked before state is committed. On apply failure the previous running instance is restarted when possible.

Expiry removes the credential from the Endpoint config and stops the previous process to revoke open connections. A one-second check detects deadlines, with additional delay possible during a configuration apply. Statistics call each Endpoint's loopback `/clients` listener and keep only byte and session counters in the response. The panel samples traffic every ten seconds and checkpoints it before managed stops. Totals survive reopening the state and restarting Endpoint. An unexpected stop or failed read can lose traffic since the last successful checkpoint. The live session count measures protocol sessions and is unavailable when there is no live sample.

A client's optional byte quota counts received and sent traffic together. The panel removes the credential after observing the threshold and restarts only the affected Inbound. Enforcement follows sampling, so traffic can exceed the configured quota between samples. An exhausted quota remains in effect when the panel reloads saved state.

Use **Client settings → Reset traffic totals** for one client or **Edit selected clients → Reset selected traffic totals** for a group. A reset restores access for a client blocked by quota if the client and its Inbound are enabled and the credential has not expired.

**Client settings → HTTP/2 connections** configures TrustTunnel's native per-credential limit, with zero meaning unlimited. The native limit counts simultaneous authenticated HTTP/2 connections. Each connection may carry several streams. Changing the limit restarts the affected Inbound.

Client settings also supports editing the display name and tags and rotating the password. Name and tag changes leave the Endpoint running. Filter the clients of an Inbound by name or tag. Rotation preserves the login, limits and counters, restarts the affected Inbound and invalidates the old link.

Create up to 50 clients at once using one display name per line. Select clients within an Inbound to enable, disable or delete them in a single apply, or edit their expiry, byte quota, HTTP/2 limit or tags. Tag edits leave Endpoint running. Delete one client from Client settings. Deletion revokes its VPN credentials, invalidates its links and removes its recorded traffic totals. Filtering clears the selection of hidden rows.

Edit an Inbound's name, listening IP, port and public address from its own panel. A change to the TLS name generates a matching certificate. Clients need a fresh link if the published address, port or TLS name changes.

Use **Delete Inbound** to remove the Inbound and its clients after explicit confirmation. This shuts down its Endpoint and removes its certificates and saved counters. Other Inbounds keep running.

Use **Copy client** to copy client settings to another Inbound. The copy keeps the display name, tags, enabled state, expiry and limits. It receives fresh credentials and independent traffic counters. Only the destination Inbound may restart.

Use **Move client** to preserve the credential, settings and accumulated traffic while changing ownership. The panel removes access from the source before starting the destination and writes the new owner after both runtime checks. Export a new link from the destination. On an apply failure, the panel stops the staged processes and attempts to restart the previous runtimes that were active and remain eligible.

## Reference audit

| Source | Revision | Findings used for TTUI |
| --- | --- | --- |
| [ttui-panel](https://github.com/trusttunnel-ui/ttui-panel/tree/91aff542a76c5242f54ead71e8da07ed00b32cf4) | `91aff542a76c5242f54ead71e8da07ed00b32cf4` | Python single-endpoint panel. The native export, split TLS identities, backup validation, rolling counters, authentication protections, component pinning and installer smoke tests provide behavioral references. The new project owns its own schema and process lifecycle. |
| [agentsys-client](https://github.com/smoothie-ws/agentsys-client/tree/727fed9d5456aa659d9724a72f5f54454017da90) | `727fed9d5456aa659d9724a72f5f54454017da90` | Base, app and mobile styles, navigation and theme controls. The editor keeps geometry and interactions separate from domain data. TTUI currently implements the theme presets and a compact list. |
| [3x-ui](https://github.com/MHSanaei/3x-ui/tree/d0dc4550c2330f53a4b6804756578bdb366d465f) | `d0dc4550c2330f53a4b6804756578bdb366d465f` | Inbound list, associated client operations and shell administration. |
| [Plasticity](https://www.plasticity.xyz/) | Public site | Secondary reference for compact layouts and restrained controls. |
| [Endpoint](https://github.com/TrustTunnel/TrustTunnel/tree/v1.3.1) | v1.3.1, `113cdc89559b9d2698e1477b3d0af89e95c0b7cf` | One listen address per native config. Named HTTP and QUIC tables. Local metrics support per-user counters and sessions. Export prints the deep link followed by QR instructions. |
| [Client](https://github.com/TrustTunnel/TrustTunnelClient/tree/v1.3.0) | v1.3.0, `232f151ea9864849a422666f1ce73ddc1bb4de3a` | Wizard imports native links; runtime supports a local SOCKS listener. |
| [Xray](https://github.com/XTLS/Xray-core/tree/v26.11.9), [routing docs](https://github.com/XTLS/Xray-docs-next/blob/7152a484fc098ce8a7c1071948cdda64384184e4/docs/en/config/routing.md) | v26.11.9, `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`; docs `7152a484fc098ce8a7c1071948cdda64384184e4` | Ordered routing stops at the first match. The implicit fallback is the first outbound. Xray's user match relies on an inbound identity, so forwarding everything through one shared SOCKS connection cannot be assumed to preserve the TrustTunnel login. |

## Capability matrix

The customer portal is available at `/client`. Clients sign in with their own VPN credentials and see their access state, expiry, traffic totals, quota and active sessions when available. A client with active access can copy its own connection link. Moving the client or rotating its password invalidates its existing portal session. The administrator IP allowlist applies only to administrator and API routes.

**Settings → Administrative audit** shows the 128 most recent events, including administrator sign-in outcomes, API-token creation and revocation, Inbound changes and client moves, metadata updates and traffic resets. Events contain timestamps, action names and internal record identifiers.

See the [administrative API reference](API.md) for token management, reading Inbounds and clients, client creation and editing, and native link export.

| Area | Existing panel | Independent implementation and remaining work |
| --- | --- | --- |
| Administration | Local credentials, TOTP, allowlist, audit | Credential generation, TOTP, IP allowlist, password change and local recovery, session controls, CSRF, rate limits and bounded audit. Named, revocable API tokens. Additional API operations pending. |
| Inbounds and clients | One endpoint, client management and sharing | Independent Inbounds with editing and deletion, client creation and deletion, native export, rename, rotation, tags, filtering, copy and move. Bulk creation, enable, disable, deletion, expiry, limits, tags and counter reset. |
| Routing | Single endpoint, Xray rules and TrustTunnel cascades | Direct, Block and managed SOCKS5 addresses, selectable as the default for each Inbound. Block uses a loopback SOCKS negotiation refusal and opens no destination. Real TCP forwarding, blocking and failure without Direct fallback are verified. Rule matching, configured proxy credentials, automatic TrustTunnel Client lifecycle, UDP verification and Geodata remain pending. |
| Statistics | Host history and endpoint metrics | Linux CPU, RAM, state volume, uptime and interface rates. Overview shows the latest 12 minute samples, and the API exposes up to 24 hours of in-memory history. Native client usage, rates, sessions, expiry and limits remain separate. |
| Maintenance | Installer, backup, recovery, updates and certificate tooling | Local archive installer with a systemd test in CI pending execution, offline and online backup management, archives for two architectures, generated Inbound trust bundle and support for an existing panel TLS certificate. Hosted bootstrap, automated TLS and update/rollback pending. |
| Interface | Legacy navigation and operational screens | Overview, nested Inbounds, appearance presets and a separate authenticated client portal. Outbounds, full visual system, localization, RTL and notifications pending. |

The pinned [Endpoint SOCKS forwarder](https://github.com/TrustTunnel/TrustTunnel/blob/v1.3.1/lib/src/socks5_forwarder.rs) can pass the Proxy Basic credential as standard SOCKS5 authentication. The pinned [Xray SOCKS implementation](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/socks/protocol.go) maps an authenticated username to the routing identity. This is a candidate for per-client rules using an authenticated listener per Inbound. Before enabling it, verify identity for both TCP and UDP. The Endpoint's SOCKS forwarder checks literal IP destinations and passes DNS hostnames onward. Enforce private-address policy at the resolving outbound as part of this work.

## Test evidence

AMD64 Linux under WSL2 with pinned upstream binaries: administrator sign-in, CSRF rejection, two independent Inbounds, native export and import, verified TLS, real TCP traffic and byte counts through both tunnels, and continued traffic through the second after revocation on the first. The test also checks that client expiry stops the affected process. The controlled destination lives inside an isolated network namespace. Edge smoke-tested desktop and mobile layouts, the clipboard, statistics and persistence of the light theme. Systemd install, public panel HTTPS, certificate renewal, IPv6, HTTP/3, UDP and ARM64 runtime remain unverified.

Local panel archives are 3,181,356 bytes for AMD64 and 2,701,272 bytes for ARM64. The AMD64 panel binary is 10,068,128 bytes unpacked. Embedded frontend sources total 10,499 bytes. The upstream AMD64 Endpoint and Client binaries are 19,592,528 and 9,676,464 bytes respectively. On WSL2, the empty panel reported 8,704 KiB RSS and used zero measured CPU ticks in a three-second sample.

Apache License 2.0.
**Outbounds → Test SOCKS5** measures TCP connection and SOCKS5 negotiation time. **Check public IP** sends a single HTTPS request through the selected proxy to [ipify](https://www.ipify.org/). The local negotiation check can pass even if public egress fails. Checks do not change routing.

Edit or disable a SOCKS5 outbound from its entry. Disabling keeps each Inbound attached and blocks forwarding until the outbound is enabled again. Changes to address or enabled state apply only to associated Inbounds. A name change leaves those processes running.
