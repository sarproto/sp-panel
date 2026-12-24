# saturn-server-panel (Go)

Zero-dependency Go server panel managing multiple isolated **SATURN v1.0** `saturn-server` instances (QUIC/H3 + TCP/TLS H2 fallback, stealth decoy, Ed25519 device auth, byte quotas, expiry, customer portal `/client`, and `/api/v1/*` REST API).

## Quick Verification

```bash
go vet ./...
SATURN_TEST_ENDPOINT=/path/to/saturn-server \
SATURN_TEST_CLIENT=/path/to/saturn-client \
SATURN_TEST_TARGET_IP=127.0.0.2 \
go test -v -count=1 ./...
```

Connection links use the canonical `saturn://v1?...#<name>` format.
