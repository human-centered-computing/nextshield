[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — local privacy gateway (pilot)

**Status: tested API/UI prototype, NOT production-ready.**

A separate [stateless Java core](java-core/README.md) is available for testing. The existing Python pilot remains the default. The Java core includes a tested internal HTTPS adapter but is not an approved installation module.

NextShield offers:
1. A browser interface to mask text, manually add sensitive terms, inspect a safe-to-copy version and restore tokens from a pasted AI response.
2. A trusted service-to-service API for NextAI: mask the **whole outbound prompt** before external providers, keep restore mappings locally in an expiring RAM vault, restore responses locally.

The existing [PII-Shield](https://github.com/human-centered-computing/pii-shield) Angular app is the authoritative rich client-side reference for OCR, DOCX/PDF/UDF and browser NER. This implementation is a **limited FastAPI text pilot**, not a copy or a replacement.

## Run
```bash
cp .env.example .env
# Edit .env with a random secret of at least 32 characters
docker network inspect nextlife-ingress >/dev/null 2>&1 || docker network create nextlife-ingress
docker compose up --build -d
# http://127.0.0.1:8188/
```
Use the local service token in the prototype interface. It is not persisted in browser storage by the application. **Never make the shared service token available in production to ordinary browsers.** For that, deploy a NextID/OIDC authenticated BFF and scoped NextRole permissions.

## Service API
Protected API operations require a trusted service token or a scoped NextID user token (see NextLife integration below).

- `POST /api/v1/encode` JSON `{"text":"Contact ada@example.com","manual_terms":["Ada Example"]}` → `masked_text,session_id,restore_key,counts,review_required,expires_in_seconds`.
- `POST /api/v1/decode` JSON `{"text":"Hello [NS_PII_…]","session_id":"…","restore_key":"…"}` → `text,restored_count,unresolved_tokens`.
- `DELETE /api/v1/sessions/{session_id}`, additionally `X-NextShield-Session-Key: <restore_key>`.
- Reuse a session by supplying `session_id` and `restore_key` to mask requests. In-memory mapping is short-lived (15 minutes), single-worker, not replicated.

Legacy aliases `/api/v1/mask` and `/api/v1/restore` remain available. Only send `masked_text` to the external AI; never send the session ID, key, original data or full API response. The UI has an explicit review checkbox and an example round trip.

Test: `python -m unittest discover -s tests -v` after `pip install -r requirements.txt httpx==0.28.1`.

## API round trip

```sh
# Set NEXTSHIELD_SERVICE_TOKEN locally; never commit or send it to the external AI.
curl -sS http://127.0.0.1:8188/api/v1/encode \
  -H "Authorization: Bearer $NEXTSHIELD_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"Contact example@example.invalid","manual_terms":[]}'
# Send only masked_text to the AI. Keep session_id and restore_key locally.
# Replace the three example values below with the encoded response and credentials.
curl -sS http://127.0.0.1:8188/api/v1/decode \
  -H "Authorization: Bearer $NEXTSHIELD_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"<AI response>","session_id":"<session_id>","restore_key":"<restore_key>"}'
```

## Security boundaries
Regex masking **is not complete PII detection, legal anonymization or a guarantee of confidentiality**. Names in natural prose, indirect identifiers, multimodal content and special categories may be missed. API always returns `review_required=true`; humans must verify masked text before sharing. No automatic remote-model calls occur in this module.

NextAI must preserve its current policy (CONFIDENTIAL requires LOCAL; RESTRICTED denied) and enforce fail-closed outbound handling. The service's initial shared token is intended only for a protected trusted-network pilot. See [threat model](docs/THREAT-MODEL.md) and [roadmap](https://github.com/human-centered-computing/nextroadmap/tree/main/NextShield). License: AGPL-3.0-or-later.


## NextLife integration — local pilot

NextLife exposes this module at `/nextshield`, through its shared shell and four-language UI. Browser API requests use a NextID RS256 access token with audience `nextshield-api`, the configured `institution_id` and the exact `nextshield.view` role. Configure `NEXTSHIELD_ISSUER`, `NEXTSHIELD_JWKS_URL` and `NEXTSHIELD_INSTITUTION_ID`. Service-token access remains available only for trusted NextAI calls. Sessions are bound to their authenticated owner, including encode reuse, decode and deletion; a different user or service cannot restore a user session even with its capability. No service secret is shipped to the NextLife browser. See the pinned deployment in [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield). This remains an incomplete text-detection pilot; no production approval is implied.

The PII-Shield interaction review informed text-file import (TXT/CSV/TSV/MD), selected-text manual masking, a private owner-only token dictionary and the three-step workflow. These are independently written adaptations; no upstream code or assets were copied. [Reference revision](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF/DOCX/UDF/OCR and NER remain planned. The dictionary is never sent to an external model or persisted by this UI.

`GET /api/v1/sessions/{session_id}/dictionary`, with `X-NextShield-Session-Key`, returns the original/token/kind entries only to the authenticated NextID owner; service-token requests are denied. The trusted NextAI encode response does not include the dictionary.
