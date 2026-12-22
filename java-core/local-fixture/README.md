# NextShield synthetic localhost API adapter

**Do not deploy this fixture to institutional/public ingress.** It accepts one
strictly synthetic two-line contact input and short, token-preserving wording from a neutral vocabulary. It cannot
process arbitrary user text, upload documents, proxy a destination or enable a
production identity/data route. The Java mTLS endpoint remains loopback-only
inside the adapter network namespace. Neither container publishes a host port.

| Exact portal route | Purpose |
| --- | --- |
| `GET /api/nextshield/health` | Actual Java mTLS readiness; JSON status only |
| `POST /api/nextshield/test/mask` | NextID local admin + same-origin JSON; `{fixtureId:"contact",mode:"normal"\|"strict",text?:string}` |
| `POST /api/nextshield/test/restore` | Same gate. Exact fixed fixture, validated placeholder shape, Java receipt, and bounded neutral wording retaining every exact placeholder once; returns `{restored:"..."}` |

Use the current generated placeholders, not IDs copied from another run. In
strict mode, a supported editable sentence is “Kullanıcının e-posta adresi
<current-email-token> olup <current-org-token> kurumuna üyeliği bulunmaktadır.”
The first exact masked output stays separate and is never edited. The legacy
`Rapor: <original masked output>` example remains accepted. Unknown, duplicate
or missing tokens, text outside the neutral vocabulary, or pasted raw email,
phone and URL text are refused with `422 FIXTURE_WORDING_OR_TOKENS_INVALID`.
This bounded editor is not a generic text-processing gateway.

The original is editable only as two exact LF-separated lines (no trailing
newline) and at most 140 UTF-8 bytes:

```text
E-posta: test-42@demo.invalid
Kurum üyeliği: Demo Team
```

The email local part starts with `fixture`, `test`, `demo`, `sample` or
`example` and permits up to three short ASCII segments with separators
`.`, `_`, `+` or `-`. The reserved `.invalid` suffix requires one or two
controlled synthetic labels (`fixture`, `test`, `demo`, `sample`,
`example`, `lab`, or `sandbox`, optionally followed by a hyphen and up to
three digits). The organization is one of those five synthetic prefixes
followed by `Team`, `Lab`, `Group` or `Unit`. Other inputs return
`422 FIXTURE_ORIGINAL_INVALID` before Java is called. Omitting `text`
still uses the original default fixture. Changing even to another permitted
synthetic original requires masking again: Java's receipt binds the exact
original, first mask, mode and service identity.

The adapter forwards no NextID token to Java. It checks issuer, signature, time,
authorized portal client and existing admin role using the local gateway's
NextID JWKS path. It does not grant roles. All fixture material stays in the
operator's private runtime folder outside the repository; request bodies,
bearer tokens, receipts and keys are not logged. Java itself independently
verifies the pinned mTLS client and receipt.

## Run in an isolated local Docker engine

Supply a private runtime directory **outside the checkout**, a prebuilt Node
image and a prebuilt canonical Java NextShield image whose
`org.opencontainers.image.revision` label matches its reviewed full Git SHA:

```sh
export NEXTSHIELD_FIXTURE_WORKSPACE=/path/to/private/runtime
export NEXTSHIELD_FIXTURE_JAVA_IMAGE=local-nextshield-java:reviewed
export NEXTSHIELD_FIXTURE_JAVA_REVISION=<full-reviewed-source-commit>
export NEXTSHIELD_FIXTURE_NODE_IMAGE=<prebuilt-local-node-image>
./java-core/local-fixture/start.sh test
```

The `test` command uses network none, creates private short-lived mTLS fixture
material, makes real Java mask/restore calls behind a synthetic signed-token
test, verifies denials, and cleans up. Set `NEXTSHIELD_FIXTURE_VERIFY_PAIR_RESTART=1` to also prove that a receipt held only in memory survives a contained pair restart with unchanged private fixture material. Pass `serve` only for a deliberately
selected localhost gateway and additionally supply `NEXTSHIELD_FIXTURE_ISSUER`
and `NEXTSHIELD_FIXTURE_PORTAL_CLIENT` from that local NextID profile.

## Explicit gateway wiring

Before any change, verify the existing gateway owns only **127.0.0.1:80** for
this profile, uses `nextlife.localhost`, and has Docker DNS resolver
`127.0.0.11`. Attach it to this particular internal fixture network with DNS
alias `nextshield-local-jwks`. Use only the exact locations in
`nginx-localhost.conf.template` under that host's server block, setting
`FIXTURE_ADAPTER` to the freshly created adapter Docker DNS name (substitute
only that variable, not the Nginx runtime variables). Validate configuration,
reload the already verified local gateway once and verify HTTP 200 health,
401 without bearer, 403 foreign Origin, 404 generic paths and 405 wrong method.
Then use the already authorized admin browser to test the two-step sample.

No public publishing, automatic gateway modification or credentials are
provided here. Keep a private previous-config backup and disconnect the
fixture network after reverting the routes. Certificate lifetime is seven days;
recreate and recheck the isolated fixture instead of weakening TLS after expiry.
