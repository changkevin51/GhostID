# Controlled OIDC observations (Block 12)

[GitHub metadata collection](github-collection.md) captures selected contexts
and pinned workflow source without requesting JWTs. Its API-verified settings or
operator-declared mode do not replace this protocol's token/STS observations.

The separate general-purpose [AWS collector](aws-collection.md) reads selected
role trust without this lab's ownership/permission/session/audience restrictions.
Its collection facts do not qualify these controlled OIDC/STS observations.

The developer-only `ghostid-probe` records selected GitHub OIDC / AWS STS
observations for the [Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md). Public GhostID
commands, schemas, approval and policy semantics remain offline and unchanged.
No SDK dependency, JWT signature verifier, SigV4 implementation, resource canary,
account-wide collector or Terraform apply operation is added.

Two completion levels are separate:

- **implementation_ready**: code/templates and account-free checks are ready.
- **live_verified**: all six real cases, qualified controls, bracketing readbacks
  and verified narrow restoration were collected. A successful observation job
  alone never establishes this level.

No real GitHub token request, AWS readback, deployment or STS call has been
performed as part of implementation. All live cases remain not run.

## Inputs and explicit boundaries

Use one authorized commercial account, the selected Block 11 role at
`module.lab.aws_iam_role.this`, and two controlled repositories. Render actual
parameters once. Freeze the exact contract, inventory and six candidate bytes.
The contract approves only approved-repository main; experimental main is `/5`.
Do not change approval or regenerate candidates after observing success.

`experiment.json` is separate version-1 lab configuration. All fields in
[the deliberately unconfigured example](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/experiment.example.json)
are required; unknown fields, wrong types, duplicate keys, trailing JSON and
unsupported versions fail. Replace every placeholder with actual values.
Hashes are lowercase SHA-256; the source revision is a full lowercase Git SHA.
Repository IDs are positive decimal strings even for legacy inventories.
For immutable inventories they must equal the Block 11 IDs.

The helper requires the canonical GitHub provider, only `sts.amazonaws.com`
in its client list, four lab ownership tags, a 3600-second role maximum and no
inline/managed permission policies or permission boundary. Additional provider
audiences or other configuration need explicit review outside this canonical
experiment. Provider reuse/create ownership remains Block 11's decision.

Commands:

```text
ghostid-probe snapshot --experiment FILE --bundle DIR --phase narrow|broad|corrected
  --capture before|after|cleanup --aws BINARY --profile PROFILE --out FRESH_DIR
ghostid-probe run --experiment FILE --snapshot DIR --case approved|experimental
  --ghostid BINARY --aws BINARY --out FRESH_DIR [--control APPROVED_REPORT_DIR]
ghostid-probe collect --experiment FILE --runs DIR --snapshots DIR
  --cleanup NARROW_RESTORATION_DIR --out FRESH_DIR
```

`snapshot` is an operator-only read operation with an explicit profile. It
verifies the account, reads exactly the role/provider and role policy lists,
and produces nonsecret provenance. It never deploys or discovers resources.
`run` requires Linux GitHub-hosted Actions, workflow_dispatch, the declared
main ref/repository and `.github/workflows/ghostid-probe.yml`. `collect` is
offline. No token-input or custom token-endpoint flags exist.

Normal tests have no cloud access and need no Terraform/AWS CLI. Explicit
integration tests use provider-free Terraform and a synthetic loopback AWS
service. No real JWT is pasted into a local terminal.

## Deployed trust and propagation

Static analysis uses `policy.json` extracted from the role readback. Proposed
render policies/plans never silently replace it. The actual role ARN, name,
path, RoleId, ownership tags, maximum duration and exact provider settings are
retained. The operator profile is not recorded or given to the probe job.

For an AWS CLI decoded object, serialize the object without editing literals.
For an RFC 3986 URL-encoded string beginning `%7B`, decode once with path-style
percent decoding. Plain JSON strings are rejected as ambiguous; `+`, literal
percent text and decoded subjects are never normalized. See
[GetRole](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html).

A before capture performs two complete readbacks at least 15 seconds apart
under a five-minute operation deadline. Both must agree and match the selected
render mode before probing. After/cleanup captures perform one complete read.
Unexpected but structurally valid trust documents are retained with their
actual/expected canonical hashes; they return exit 2, not a pass. Structural
hashing ignores object-key order while retaining array order and exact strings.

One operator coordinates phases across both repositories. GitHub concurrency
is repository-scoped and is not a global lock. Each phase has a 20-minute
window from its before capture through its final readback, including queue and
installation time. Prepare tools/source first; recapture rather than reusing
stale preparation. No probes span a phase change.

Before/after RoleId, role settings, provider settings and trust must agree.
RoleId/provider identity stay fixed across phases. Phase order must be narrow,
broad, corrected. Readback consistency does not guarantee every STS endpoint
has propagated the same copy; hashes are artifact facts, not signatures or
proof of the policy version serving a request. See
[IAM eventual consistency](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html).

## Token, credentials and session proof

The probe requests a fresh `sts.amazonaws.com` token from the runner's HTTPS
OIDC URL and bearer variables. Only a reviewed `.actions.githubusercontent.com`
host boundary is accepted; redirects, userinfo and nonstandard ports are
rejected. HTTP uses TLS verification, no inherited proxy, a 15-second deadline
and a 64 KiB response limit. Errors expose fixed codes, never URLs/bearers/body.

Only needed claims are projected. Validate issuer, string audience, repository
and owner IDs/names, exact branch/dispatch context, hosted-runner context,
workflow/commit/run correlation and validity times. Allow 60 seconds of clock
skew; issuance must be within two minutes and at least 30 seconds of token
lifetime must remain. Decode RS256 JWT structure without claiming signature
authentication. AWS validates the presented token. Unmatched/custom/mixed
subjects fail coverage; no identity is reconstructed or added to approval.
See [GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc).

The exact token is written to a private file (0700 directory, 0600 file) outside
artifacts and passed through `file://`, never process arguments. STS uses the
validated regional endpoint, `--no-sign-request`, 900 seconds, TLS verification,
bounded timeouts and a safe correlation session name. No session policy is
passed. Child profiles, ambient credentials, web identity/container settings,
configured endpoint overrides, proxies, custom CA overrides and prompts are
isolated. CLI retry count is one.

Credentials remain private in memory. Only the newly returned credentials
enter the signed GetCallerIdentity child's environment. No ~/.aws files,
GITHUB_ENV, outputs or credential responses are written. Confirm account,
assumed-role ARN, RoleId/session identifier and expiration. STS ARNs use
`assumed-role/ROLE-NAME/SESSION`, without the IAM role path. GetCallerIdentity
requires no resource permission policy:
[AWS identity API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

Issued credentials with failed/wrong identity proof remain recorded as
`credentials_unconfirmed`; they are never replaced by ambient credentials.
Temporary token files are deleted after the call and on ordinary cancellation
(SIGINT/SIGTERM). Hard runner termination cannot guarantee deletion or artifact
delivery. Tokens are outside upload paths; missing/cancelled cases are incomplete.

## Classification, controls and retries

| Static prediction | Qualified observation | Comparison |
|---|---|---|
| Admission | Target session confirmed | admission_agreement |
| Nonadmission | Authorization denial | nonadmission_consistent |
| Nonadmission | Target session confirmed | discrepancy |
| Admission | Authorization denial | discrepancy |
| Indeterminate | Any | inconclusive |
| Any | Token/provider/transport/configuration failure or drift | inconclusive |

AWS CLI 2.37.12 is pinned. Parse JSON stderr `Code`/`Message` shape, retaining
only recognized codes and a valid request ID when available. Unknown, legacy,
truncated or contradictory output is a protocol error. English message text
and native nonzero exit alone never classify denial. Request IDs can be null;
debug output is never enabled. See [structured CLI errors](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-error-format.html).

`AccessDenied` is a provisional authorization observation. Token errors such
as InvalidIdentityToken/ExpiredToken/IDPRejectedClaim remain inconclusive.
Throttle/service/transport timeouts are distinct. An experimental probe requires
the same-phase sanitized approved success report, with identical snapshot and
input hashes. Final qualification also requires the closing readback and all
phase timing checks. AWS denial does not identify the causal policy statement;
GhostID's explicit-Deny pointer is separate evidence.

Retry only allowlisted transient failures, at most three attempts with 2/4
second backoff and a new token for each assumption. Never automatically retry
an unexpected success/denial into a favorable outcome. Explicit reruns remain
separate reports; collect retains them all. Any unexpected successful assumption
remains material, even after a later denial. Earlier incomplete attempts cannot
silently become a complete suite through another successful run.

## Version-1 schemas and artifacts

All new-schema fields are required, with null for unavailable pointer facts.
No existing GhostID schema gains fields. The exact types are in
[types.go](https://github.com/changkevin51/GhostID/blob/main/internal/labprobe/types.go).

| Object | Fields |
|---|---|
| Snapshot | version, kind, experiment_id/hash, phase, capture, times, account, role, provider, policy encoding/byte/canonical/expected hashes, fixed inputs, AWS version/digest, artifact hashes, readbacks |
| Probe | version, kind, experiment_id, phase, case, run, target, role_id, provenance, claimed_token, static, attempts, comparison, cleanup, errors, exit |
| Provenance | snapshot/experiment hashes, source revision, GhostID/probe/AWS digests, AWS/Go versions, fixed input hashes, control hash |
| Static | check_status, check_exit, copied candidate, JSON/text hashes |
| Attempt | number, times, endpoint, session_name, token issuance/expiry, native exits, observation, service code/request ID, credentials_issued, credential_expiration, confirmed identity, fixed reason |
| Experiment result | version, kind, experiment_id, status, completion_level, counts, cases, snapshots, cleanup, sessions_expire_at, errors, exit |

Observations: session_confirmed, authorization_denied, credentials_unconfirmed,
token_provider_error, transient_error, configuration_error, protocol_error.
Probe comparisons can be pending_phase_validation, discrepancy or inconclusive.
Collector comparisons add admission_agreement/nonadmission_consistent.
Collector statuses: matched_expectations, discrepancy, incomplete, collection_error.
All cases and known outside-contract findings remain visible.

Output directories must be fresh. Publication is buffered/atomic under a
single writer. Upload only generated probe.json, check.json/check.txt,
snapshot.json, policy.json, contract.json, inventory.json, candidates.json and
summary.md. The collector publishes experiment.json and summary.md locally.
No raw diagnostics, environment dumps, token paths/JWTs/signatures, OIDC bearer,
access keys/secret keys/session tokens, plans, state or binaries are uploaded.
Reports use allowlisted output construction; masking is not a redaction strategy.
Summaries are bounded, ASCII quoted and Markdown/HTML escaped.

| Exit | Lab meaning |
|---|---|
| 0 | Successful capture or complete expected case observation; collect additionally requires six qualified cases and narrow restoration |
| 1 | Discrepancy/unexpected result |
| 2 | Incomplete configuration, coverage, controls, provenance or observation |
| 3 | Usage, protocol, collection/tool/output error |

Aggregate precedence is 3 > 2 > 1 > 0; definitive findings survive incompleteness.
Workflow success means case collection/delivery only. Final live_verified comes
only from collection. Broad static check still exits 1, even when the experiment
matches expectations. No resource access, third-party control, production
exploitability or exhaustive correctness is claimed.

See [installation and execution](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/README.md), [contracts](contracts.md),
[inventories](inventories.md), [reports](reporting.md), [diff](diff.md),
[Terraform plans](terraform-plans.md) and [CI boundaries](ci.md).
