# Changelog

Versions are named by publication date: YY.MM.DD.

## 26.12.24

- Security: restrict `--logfile` startup option to `/var/lib/saturn/logs`, add HSTS headers in HTTPS mode, fix `/root/saturn-signin.txt` creation umask, remove unneeded `saturn.service` sudoers entries, and bound post-auth `current_password` checks.
- Fixes: allow CSS `data:` images in CSP (restoring custom checkboxes and select arrows), bracket IPv6 addresses in quick-setup/custom setup, create pre-config backups for raw TOML and startup options, fix `acme.py` hostname normalization and per-host error isolation, fix `saturn info`/`saturn recover`/HTTPS install exit codes, and fix `smoke-install.sh` octal arithmetic on days 01–09.
- Compatibility: accept both `saturn://`, `saturn://`, and `saturn://` export deep links in both the Python panel and Go `saturn-server-panel`.
- Go `saturn-server-panel`: inject release version via `-ldflags`, release `p.mu` during PBKDF2 login verification, handle blocked SOCKS connections concurrently, prune scheduled backups to 7 copies, clear session cookie on TOTP changes, fix `aria-current`, upgrade binary on reinstall, add SVG favicon, and run Go tests/ship `saturn-server-panel-install.sh` in releases.
- Branding & docs: add hero banner, badges, SVG favicon, and fix stale service/documentation references.

## 26.12.22

- Add the standalone zero-dependency Go `saturn-server-panel` implementation with Linux `amd64` and `arm64` release archives.
- Add CI workflow for `saturn-server-panel` and attach server-panel Linux archives to GitHub releases.
- Clean up repository ignore rules for caches, editor state, and local specs.

## 26.11.26

First MVP release of the saturn web panel for a single Saturn Endpoint.

- Browser-first setup: managed HTTPS with Caddy, initial administrator credentials, and one-click node creation on the panel hostname.
- Install with one command and no domain: the panel binds to the server IP and prints its HTTP URL; one-click node creation also works when the panel is opened by IP.
- Dashboard with service states, node readiness, host resources, traffic and load history, certificate expiry warnings, and recent administrative activity.
- Client management with `saturn://` links, QR codes, TOML exports, per-client connection limits, and live counters from loopback Endpoint metrics.
- Saturn endpoint settings, TLS hosts, connection filters, advanced TOML editing, and startup options with reviewed diffs and automatic recovery.
- Xray routing editor with outbounds, ordered rules, geodata uploads, and Saturn cascades.
- Backups with verification, import, restore, and schedules; TOTP authenticator and IP allowlist; service logs and diagnostics.
- In-panel updates from official GitHub releases with a configuration snapshot and rollback on failure; updates wait for services to settle and `saturn recover` restores a saved copy.
- Minimal borderless interface in the agentsys-client style with dark and light themes.
- Release archive ships minified sources without documentation files; installed services skip bytecode caches.
