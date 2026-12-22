# NextShield operational diagnostics policy

[`diagnostics-v1.json`](diagnostics-v1.json) is a versioned release artifact for
privacy-minimized application diagnostics. It registers five NextVoice → NextOrg connection events and two
NextVoice → NextID verification failures during closure assessment. It is deliberately separate from the
rule-based text masking API; **do not send log messages, stack traces, request
payloads, file names, identities, or other free-form application data to it.**

1. Authenticate the workload and bind its module to the configured route or
   service identity. Don't trust a module identifier chosen by the caller.
2. Accept one exact registered event code and look up the pair of verified
   module and code. Drop unknown codes. The catalog, never the producer or a
   translated UI message, supplies the level, component, dependency, fixed
   message and status family.
3. Use the receiver's clock for event time. Module version is optional and
   must come from trusted build metadata, never a form or request input; omit
   invalid or unknown versions. Do not add subjects, addresses, institution,
   instance hostnames, URLs, correlation IDs, exact payloads or error text.
4. Export a separate allowlisted review projection; use the UTC day instead
   of the exact timestamp when sharing externally. Users may preview it. The
   policy does not grant export or publication permission.
5. Consumers package a pinned reviewed copy at build time and check its
   schema. Missing, incompatible, or unreadable policy means do not store
   the event; never use dynamic fallback or fetch a replacement from an
   untrusted network. Diagnostic failure must not break normal business
   behavior.

The catalog is reviewed source. Adding a module or code is a release change,
not a runtime right to provide a message. Keep messages fixed, provider- and
person-neutral; don't put inferred identity or user instructions in them.
The policy does not inspect or alter existing audit and security logs.

Verify the packaged catalog and execute synthetic tests from the repository:

```sh
python3 policies/verify_diagnostics.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s policies -v
```

The Python functions are a dependency-free reference implementation for
checked projection. They are not a network service. NextShield's independent
[mTLS text service](../java-core/README.md) has an explicit one-way sanitizer
for separate, authorized workloads that actually need to redact text.
