# Threat model and release acceptance

The Java service is not a browser endpoint or an AI proxy. It verifies mTLS and binds one exact client certificate to one configured service principal per instance. Deployments must not treat that service principal as a human identity. Original text, receipts, and any restored text stay inside the authorized trust boundary. Only the reviewed masked text can go to an authorized provider. Masking is not anonymization.

## Before migration

- Define the separately authenticated NextID boundary for browser access, if required. Do not reuse the retired browser contract or shared bearer token for the Java API.
- Verify NextAI fails closed before any protected upstream request on timeout, transport failure or invalid masking proof. Establish receipt lifetime and key rotation, and test wrong principals, altered receipts, malformed tokens and unauthorized restores.
- Verify the application, gateway and caller do not retain content, receipts, mappings, personal records or request data in logs, traces, temporary files or backups.
- Review multilingual false negatives, privacy controls and rollback with synthetic fixtures. Keep external sharing of restored text disabled. Do not expose the private mTLS endpoint at general ingress.
