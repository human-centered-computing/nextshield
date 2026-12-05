# Threat model and production acceptance

## Trust boundary
Original PII, reversible mapping, session ID and restore key remain with NextShield in the trusted institution network. External AI must receive only masked text; the model may change tokens and expose residual contextual identifiers. Masking is **not** anonymization.

## Risks
1. Missed free-form names, indirect identity clues, Turkish/Arabic/German sensitive prose and OCR/image text; broad multilingual and human-reviewed evaluation required.
2. Session key theft, browser XSS, cross-tenant token restoration; the local pilot validates scoped NextID user tokens and binds capabilities to owners, while trusted NextAI uses a separate shared service token. This is not a completed production multi-tenant security review.
3. Failed vault, timeout, fallback adapter or legacy /assist bypass; all external NextAI paths must fail closed.
4. Outbound prompt metadata, provider debugging, reverse-proxy/APM logs or browser extensions leaking raw data.
5. One-worker RAM vault loses mapping on restart/expiry and cannot support multi-instance routing.

## Acceptance gates
- Verify with synthetic canary tests that **every external transport** (API, Gemini/Codex CLI, Hybrid fallback, legacy /assist, workers) is masked before outbound HTTP and cannot bypass NextShield after a failure.
- Preserve NextAI PUBLIC/INTERNAL, CONFIDENTIAL(local only) and RESTRICTED(deny) rules.
- Validate same-session restore, cross-session denial, immediate deletion, TTL behavior, role-based NextID/OIDC, user/institution isolation, access logging without raw data, and rate limits.
- Run independent security and KVKK/DPIA reviews; calibrate PII recall, precision, false-negative leakage risk and human correction time.
- Prevent public deployment of the prototype shared service token.

