# Administrative API

Create a named token in **Settings → API tokens** and copy it when issued. Tokens default to read-only. Select the client-management permission explicitly to create and edit clients and export their links. Send the token in the `Authorization: Bearer` header over HTTPS or through an SSH tunnel to the loopback listener. Revoke a token to stop access immediately.

## Inbounds

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/inbounds
```

```json
[{"id":"0123456789abcdef01234567","name":"Main","listen_address":"0.0.0.0:8443","public_address":"vpn.example.com:8443","enabled":true,"running":true,"client_count":1}]
```

## Clients

Substitute the Inbound ID returned by the first request.

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients
```

```json
[{"name":"Laptop","login":"vpn-0123456789abcdef","tags":["Office"],"enabled":true,"expires_at":null,"quota_bytes":0,"max_http2_connections":0,"quota_reached":false}]
```

The API returns `401` for invalid or revoked tokens, `403` for missing permissions and `404` for missing resources. Error responses use `{"error":"message"}`. Collection responses omit VPN passwords and connection links. Zero represents unlimited for quotas and connection caps.

## Create a client

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" -H 'Content-Type: application/json' \
  --data '{"name":"Laptop"}' http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients
```

Success returns HTTP `201` and the client metadata, including its login. When the Inbound is active, creation may restart its Endpoint.

## Export a connection link

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef/link
```

Success returns `{"link":"saturn://v1?…"}`. Treat this response as a credential. A client without active access returns HTTP `409`.

## Edit a client

```sh
curl -fsS -X PATCH -H "Authorization: Bearer $SATURN_TOKEN" -H 'Content-Type: application/json' \
  --data '{"enabled":false,"tags":["Office"]}' \
  http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef
```

Supported fields are `name`, `tags`, `enabled`, `expires_at`, `quota_bytes`, and `max_http2_connections`. Use an RFC 3339 timestamp for expiry or an empty string to clear it. Use an empty array to clear tags. Omitted or null fields are left unchanged. Success returns HTTP `200` and the updated metadata. Changes to access or limits may restart the Inbound.

## Read or reset traffic totals

```sh
client=http://127.0.0.1:8080/api/v1/inbounds/0123456789abcdef01234567/clients/vpn-0123456789abcdef
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" "$client/usage"
curl -fsS -X POST -H "Authorization: Bearer $SATURN_TOKEN" "$client/usage/reset"
```

A read returns `{"username":"vpn-0123456789abcdef","sessions":null,"rate":null,"inbound":17,"outbound":5}`.
Traffic is measured in bytes. A null session count indicates live sessions are unavailable. If there is no live or saved sample, the API returns HTTP `503`. Reset requires client-management permission and returns HTTP `204`.
When two recent native samples are available, `rate` contains `inbound_bytes_per_second` and `outbound_bytes_per_second`.

## Read host metrics

```sh
curl -fsS -H "Authorization: Bearer $SATURN_TOKEN" http://127.0.0.1:8080/api/v1/host
```

The response contains `current` and `history` with CPU percentage, RAM and state-volume sizes in bytes, server uptime in seconds and aggregate byte rates across non-loopback interfaces in the host network namespace. Interface layers can count the same packet more than once. The history holds up to 1,440 minute samples and resets when the panel restarts. Missing readings are null.
