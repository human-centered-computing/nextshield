[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield

NextShield is a Java 17 service for masking text and restoring only verified placeholders inside a trusted institutional boundary. It stores no per-request mappings and sends no requests to AI providers. Masking is not a guarantee of anonymization.

- **Build:** `docker build -t nextshield-java:local .`
- **Run:** Copy `.env.example` to `.env` and configure one authorized caller. After preparing the credentials described below, run `docker compose up --build -d`.
- **Credentials:** Use a dedicated, operator-managed directory containing `server.p12`, `keystore.pass`, `trust.p12`, `truststore.pass`, and a 32-byte raw `receipt.key`. Grant the container UID 65534 read access without making the directory or files public. Do not put credentials in this repository.
- **Network:** Compose publishes no host port. A specifically authorized service must reach the private network and authenticate with its exact pinned client certificate. A running container is not proof of readiness: verify `GET /v1/health` from that caller.
- **Migration:** No public browser endpoint or NextID browser adapter is included. Do not deploy this over an existing installation until the NextAI caller, approved NextID boundary, protected-request blocking, and rollback are verified. See [internal API and release gates](java-core/README.md).

Tests: `./java-core/test.sh` and `./java-core/test-internal.sh`.
