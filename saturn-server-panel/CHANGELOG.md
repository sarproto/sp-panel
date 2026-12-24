# Changelog

## 26.12.24

- Inject release version into binaries via `-ldflags="-X main.version=$VERSION"`.
- Release `p.mu` during PBKDF2 password verification on `/login` and evict expired/oldest IP rate-limit entries instead of permanently blocking new IPs at 256.
- Add `Strict-Transport-Security` header under TLS, cache static CSS/JS/SVG assets, clear session cookie on TOTP changes, and fix `aria-current` navigation states.
- Accept both `saturn://v1?`, `saturn://v1?`, and `saturn://?` links in export validation and clipboard helper.
- Handle blocked SOCKS5 connections concurrently with a bounded semaphore.
- Retain latest 7 backups when scheduled backups run.
- Support upgrading the binary cleanly during `scripts/install.sh` reinstall with readiness retries.
- Add SVG favicon and stabilize `TestAuthenticatorEnrollmentAndReplay` across 30-second step boundaries.

## 26.12.22

- Independent Go panel, administrator sign-in, browser views and appearance presets.
- Isolated Saturn Inbounds with native link export, client expiry and live statistics.
- Persistent byte totals across managed Endpoint restarts and panel restarts.
- Linux AMD64 and ARM64 panel archives and checksums.
- Native integration tests for link import, verified TLS, concurrent tunnels, traffic, revocation and expiry.
