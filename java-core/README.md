# NextShield stateless Java core

**Java 17 library and private HTTPS service. Not a public API or an accepted institutional rollout.**
The repository Dockerfile and Compose now build this Java service only. The prior HTTP API and browser integration are not compatible with this service.

The library masks bounded UTF-8 text. Normal mode is the default; Deep adds rules
for fields such as institution affiliation. Patterns and explicit literal terms
are limited and do not prove anonymization or determine authorization to publish.

Only the masked text may leave the trusted boundary. Restoration takes the
original text, masked text, processed masked result, matching mode and manual
terms, and the authenticated receipt. The same verified actor and tenant must
make both calls. A host-supplied HMAC key verifies the pair and reconstructs the
mapping for that call. The caller retains the receipt; the server needs no
per-request dictionary, database, cache, or outbound connection. The library
does not log. The JVM may hold transient strings in memory; this is not a secure
erasure guarantee.

Restoration fails as a whole for an invalid receipt, wrong actor or tenant,
changed original/masked pair, or extra, repeated, missing or malformed tokens.
It never guesses token values. A valid receipt proves the source/mask pair and
actor, not the truth or safety of the AI response. Never forward a restored
result automatically to an external provider.

Run synthetic tests using JDK 17 or later:

```sh
./java-core/test.sh
```

## Internal API pilot

The adapter accepts TLS 1.3 with mandatory client certificate verification and
a separate exact SHA-256 leaf-certificate pin. That certificate maps to one
configured NextShield **service** tenant and subject; do not share that
identity across tenants or use it as human authorization. Do not forward or
trust actor headers. The adapter does not need a database or outbound access
and never writes request/response content, headers, mappings or receipts to disk
or logs. TLS is end to end from the internal calling service. Do not publish its
port to general ingress or forward this API through an access-logging proxy.

| Exact route | Method | Input and result |
| --- | --- | --- |
| `/v1/health` | GET | Authenticated readiness response `OK` |
| `/v1/mask` | POST | Form fields `text`, optional `mode=normal\|strict`; UTF-8 masked text with `X-NextShield-Receipt` and `X-NextShield-Mode` |
| `/v1/restore` | POST | Form fields `original`, `masked`, `processed`, `mode`, `receipt`; UTF-8 restored text or a generic rejection |

Use `application/x-www-form-urlencoded` for POSTs, strict UTF-8 values, no
query parameters and no browser Origin. Failed verification is `422
REQUEST_NOT_VERIFIED`; service failure is `503 SHIELD_UNAVAILABLE` or a
transport failure. The calling service must block the protected upstream
request on any error, timeout, or missing proof. The adapter does not proxy AI.
Use Strict for the stronger patterns; unsupported formats/languages are not
guaranteed masked. Manual terms presently exist only in the library.

Docker build: `docker build -t nextshield-java:local .`. Compose is internal-only and publishes no ports.
Supply `NEXTSHIELD_KEYSTORE_FILE` and `NEXTSHIELD_TRUSTSTORE_FILE` (PKCS12
server key/chain and restricted trust anchors), their corresponding
`NEXTSHIELD_KEYSTORE_PASSWORD_FILE` and `NEXTSHIELD_TRUSTSTORE_PASSWORD_FILE`,
and `NEXTSHIELD_RECEIPT_KEY_FILE` (32 random bytes, raw). Mount those files
read-only with access for UID 65534. Configure `NEXTSHIELD_CLIENT_SHA256`
(64 hex characters), `NEXTSHIELD_TENANT`, and `NEXTSHIELD_SUBJECT`. The
default bind is `127.0.0.1:8443`; for Docker set
`NEXTSHIELD_BIND=0.0.0.0` only on an isolated internal network without a
published port. Prefer a read-only filesystem, drop all capabilities and use
a no-new-privileges policy. Validate gateway-level no-retention separately.
Run `./java-core/test-internal.sh` for disposable loopback mTLS checks with
OpenSSL, curl, and JDK tooling.

## Release gates

1. Validate internal caller enrollment/rotation and network isolation; this adapter deliberately authorizes only one certificate and service principal per instance. Define a separately authenticated NextID boundary before accepting human or multi-tenant traffic.
2. Supply a dedicated random receipt key through deployment secret management,
   never source code, build arguments, or logs. Define key rollover, receipt
   lifetime/replay policy, and behavior across changes to masking rules.
3. Verify no uploads, request/response bodies, receipts, mappings, or
   person-level event records persist in the adapter, gateway, tracing system,
   error reports, or temporary files. Verify that protected upstream calls fail
   closed while the service is unavailable.
4. Define API/schema separately from the Python compatibility contract. Verify
   supported plaintext/file formats and language coverage with synthetic data.
   Keep this service out of the default installer until the internal API,
   pinned Java image, end-to-end tests, and rollback path are verified.
