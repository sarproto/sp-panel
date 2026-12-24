# Saturn Server Panel

Follow the product contract and architecture docs in `saturn-server-panel/README.md` and `saturn-server-panel/API.md`. The independent implementation lives in `saturn-server-panel/`. The parent Python project is a reference.

- Keep one local administration process, a compact server-rendered UI and isolated Endpoint instances. Use explicit native settings confirmed against pinned upstream sources.
- Keep the panel unprivileged. Restrict credentials, state and private keys to the service user. Never log credentials or export links.
- Confirm runtime state before reporting success. Test failure, rollback and isolation with real binaries. Record unverified features and measurements in the new project's README.
- Use the agentsys-client tokens, compact controls and four primary navigation areas. Keep client actions nested inside their Inbound. Verify themes, mobile layouts and RTL in a browser.
- From `saturn-server-panel/`, run `go test ./...`, `go vet ./...` and `bash scripts/test-native.sh` on Linux AMD64. Build archives with `bash scripts/build-release.sh`. Run `go run . init` followed by `go run . serve -endpoint /absolute/path/to/saturn_endpoint` for local development. Keep build artifacts and private state out of Git.
- Only ship authenticated and tested functionality. Bind administrative HTTP to loopback and keep TLS verification enabled for VPN connections.
