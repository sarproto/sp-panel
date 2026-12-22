# Changelog

Versions are named by publication date: YY.MM.DD.

## 26.12.22

- Add the standalone zero-dependency Go `spui-server-panel` implementation with Linux `amd64` and `arm64` release archives.
- Add CI workflow for `spui-server-panel` and attach server-panel Linux archives to GitHub releases.
- Clean up repository ignore rules for caches, editor state, and local specs.

## 26.11.26

First MVP release of the spui web panel for a single Spui Endpoint.

- Browser-first setup: managed HTTPS with Caddy, initial administrator credentials, and one-click node creation on the panel hostname.
- Install with one command and no domain: the panel binds to the server IP and prints its HTTP URL; one-click node creation also works when the panel is opened by IP.
- Dashboard with service states, node readiness, host resources, traffic and load history, certificate expiry warnings, and recent administrative activity.
- Client management with `sar://` links, QR codes, TOML exports, per-client connection limits, and live counters from loopback Endpoint metrics.
- Spui endpoint settings, TLS hosts, connection filters, advanced TOML editing, and startup options with reviewed diffs and automatic recovery.
- Xray routing editor with outbounds, ordered rules, geodata uploads, and Spui cascades.
- Backups with verification, import, restore, and schedules; TOTP authenticator and IP allowlist; service logs and diagnostics.
- In-panel updates from official GitHub releases with a configuration snapshot and rollback on failure; updates wait for services to settle and `spui recover` restores a saved copy.
- Minimal borderless interface in the agentsys-client style with dark and light themes.
- Release archive ships minified sources without documentation files; installed services skip bytecode caches.
