# GhostID

GhostID is an offline security CLI for GitHub Actions OIDC federation into AWS
IAM roles. Its central question is whether a role's actual trust configuration
admits an identity outside the set the organization explicitly approved.

**Status: Block 14.** `eval` evaluates one supplied context against the supported
trust-policy subset. `check` compares a nonempty supplied candidate list with
an exact approval contract for one declared role, identifying admitted identities
outside that approved set. The evaluator supports combined `StringEquals` and
`StringLike` clauses, alternative values, multiple Allow/Deny statements,
Statement objects and singleton Action/Federated arrays. Matching Denies
override matching Allows. `generate` constructs a finite candidate array from
an explicit offline GitHub context inventory, with legacy/immutable subject
formats and branch, tag, environment and pull request contexts. `check --format text`
explains concrete static counterexamples, matching Denies, and incomplete rows
using recorded evidence and original policy values. `check-plan` extracts one
selected proposed IAM role's trust policy from an exported Terraform saved plan
and runs the same checker. `diff` compares two raw policies under one fixed
contract and candidate set, reporting added/removed access and new, persistent,
or resolved violations. Its regression exit 1 concerns new violations only.
Live AWS verification has not been performed.

The separate optional [GitHub collector](docs/github-collection.md),
`ghostid-github`, reads explicitly selected repositories and their default-branch
workflow source. It exports a reviewed full or explicitly partial inventory for
the unchanged generator, with conservative legacy/immutable mode resolution.
Provider/audiences remain declared, and approval remains independently supplied.
Collection does not prove token issuance, workflow reachability or AWS access.
No live GitHub collection has been performed.

The separate optional [AWS collector](docs/aws-collection.md), `ghostid-aws`,
reads explicitly selected deployed roles or one IAM path prefix from a declared
account using an existing named profile and external AWS CLI. It preserves full
trust policies, provider metadata and bounded provenance in a private bundle.
Collection has no security verdict and creates no approval or candidates; use
the unchanged offline checker/diff with independent intent. Live collection has
not been performed.

The [Terraform trust lab](lab/terraform/README.md) renders HCL-authoritative
narrow, broad and Deny-corrected policies with fixed approval and inventory
in both explicit subject formats. A developer-only `ghostid-lab` helper
prepares bundles and genuine account-free saved plans. Optional cloud deployment
is manual; no deployment or OIDC/STS verification is implied.

The separate [controlled OIDC lab](lab/oidc/README.md) provides `ghostid-probe`,
manual workflow templates and sanitized six-case collection. It compares fresh
GitHub-token/STS observations with actual deployed-policy readbacks under fixed
intent. Account-free implementation checks do not establish `live_verified`;
that requires separately authorized hosted cases, valid controls and cleanup.

Code CI verifies proposed code natively on Ubuntu and Windows. A separate PR
policy regression gate uses exact event base/head Git revisions, a base-built
evaluator, and frozen base approval/inventory controls. The dedicated
[synthetic example](examples/ci/README.md) is undeployed. See [CI setup and
rollout](docs/ci.md) before requiring the new check: initialization needs separate
review, and a no-new result can still contain persistent violations.

The public GhostID CLI uses only the Go standard library and needs no network
access or credentials. The separate lab executes locally installed Terraform;
tool/provider acquisition is an explicit preparation step.

## Build

Requires Go 1.23 or later.

```sh
# macOS / Linux
go build -o bin/ghostid ./cmd/ghostid

# Windows (PowerShell)
go build -o bin/ghostid.exe ./cmd/ghostid
```

## Usage

```
ghostid eval --policy <trust-policy.json> --identity <identity.json>
ghostid check --policy <trust-policy.json> --contract <contract.json> --identities <candidates.json> --role <role-arn> [--format json|text]
ghostid generate --inventory <inventory.json>
ghostid check-plan --plan <terraform-plan.json> --resource <exact-address> --contract <contract.json> --identities <candidates.json> --role <role-arn> [--format json|text]
ghostid diff --before-policy <before.json> --after-policy <after.json> --contract <contract.json> --identities <candidates.json> --role <role-arn> [--format json|text]
```

An identity context is a synthetic JSON object. It is not a JWT:

```json
{
  "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
  "aud": "sts.amazonaws.com",
  "sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
}
```

## Examples

For an editable walkthrough of narrow trust, broad trust, a Deny correction,
policy comparison and a synthetic Terraform plan, use the
[playground](examples/playground/README.md).

The fixtures live in `testdata/`. In PowerShell, use `.\bin\ghostid.exe` and
`$LASTEXITCODE` in place of `./bin/ghostid` and `$?`.

```sh
# Exact match: decision "matches_trust", exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/prod-main.json; echo $?

# Different repository: decision "does_not_match_trust" (sub check false), exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/experimental-main.json; echo $?

# Broaden to the organization on main: decision "matches_trust", exit 0
./bin/ghostid eval --policy testdata/policies/org-wildcard-stringlike.json --identity testdata/identities/experimental-main.json; echo $?

# Narrow again to production, any branch: decision "does_not_match_trust", exit 0
./bin/ghostid eval --policy testdata/policies/prod-any-branch-stringlike.json --identity testdata/identities/experimental-main.json; echo $?

# Unsupported StringNotLike operator: decision "indeterminate", exit 2
./bin/ghostid eval --policy testdata/policies/stringnotlike.json --identity testdata/identities/experimental-main.json; echo $?

# Non-ASCII supplied value in a wildcard clause: decision "indeterminate", exit 2
./bin/ghostid eval --policy testdata/policies/prod-any-branch-stringlike.json --identity testdata/identities/prod-unicode-branch.json; echo $?

# Malformed policy: diagnostic on stderr, empty stdout, exit 3
./bin/ghostid eval --policy testdata/policies/malformed.json --identity testdata/identities/prod-main.json; echo $?
```

Example output for the second command:

```json
{
  "decision": "does_not_match_trust",
  "scope": "supplied_identity",
  "statement": "/Statement/0",
  "reason": "supplied context differs from the statement in: sub StringEquals",
  "checks": [
    { "field": "providerArn", "pointer": "/Statement/0/Principal/Federated", "match": true },
    { "field": "aud", "operator": "StringEquals", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud", "match": true },
    { "field": "sub", "operator": "StringEquals", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub", "match": false }
  ],
  "resolution": "no_allow_match",
  "effect": "Allow"
}
```

(The actual output is the same JSON with each check spread over several lines.)

The same experimental context is rejected by the exact production subject,
admitted by `repo:ghostid-lab/*:ref:refs/heads/main`, and rejected again by
`repo:ghostid-lab/production-deploy:ref:refs/heads/*`. Each condition check names
its operator. If a claim appears under both operators, both clauses must match.

`StringLike` is case-sensitive and matches the entire string: `*` matches zero
or more characters and `?` matches one. Wildcard patterns and their supplied
values must be ASCII. Literal Unicode without wildcards compares exactly;
non-ASCII wildcard cases are `indeterminate` with no checks.

## Alternatives and multiple statements

Values inside one condition array are alternatives (OR). Distinct condition
clauses combine with AND. Each statement checks its own provider, audience, and
subject. A matching Deny overrides every Allow; otherwise any matching Allow
admits the context.

```sh
# One allowed subject rejects release: does_not_match_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/prod-release.json; echo $?

# A later value alternative admits release: matches_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-main-release.json --identity testdata/identities/prod-release.json; echo $?

# A later Allow statement admits experimental: matches_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-or-experimental.json --identity testdata/identities/experimental-main.json; echo $?

# Mixing the audience from one statement with the subject from another fails
./bin/ghostid eval --policy testdata/policies/cross-statement-audiences.json --identity testdata/identities/experimental-main.json; echo $?

# A matching Allow plus a matching Deny: explicit_deny, exit 0
./bin/ghostid eval --policy testdata/policies/allow-plus-deny.json --identity testdata/identities/prod-main.json; echo $?

# A matching Allow plus unsupported semantics: indeterminate, exit 2
./bin/ghostid eval --policy testdata/policies/allow-plus-unsupported.json --identity testdata/identities/prod-main.json; echo $?
```

The release example's subject check reports the aggregate OR outcome and both
original alternative indices:

```json
{
  "field": "sub",
  "operator": "StringEquals",
  "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub",
  "match": true,
  "alternatives": [
    { "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/0", "match": false },
    { "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/1", "match": true }
  ]
}
```

One statement retains the flat `statement` and `checks` fields. Multiple
statements instead use `statements`, with a `statement` pointer, `effect`, `match`, and
complete `checks` for each group. The experimental example reports Statement 0
as false and Statement 1 as true; the top-level decision is `matches_trust`.
All groups and alternatives appear in source order, including failed and
duplicate alternatives. Scalar checks omit `alternatives`.

The entire policy and every recognized wildcard alternative must be supported
before a decision is made. A matching alternative or statement cannot hide a
variable, malformed item, unsupported Deny, or non-ASCII wildcard case elsewhere.
Indeterminate results omit checks, groups, and definitive Effect/resolution metadata.

## Explicit Deny and resolution

A Deny uses the same supported provider, action and complete audience/subject
conditions as an Allow. Its conditions match normally; they are not inverted.

| Resolution | Decision | Meaning |
|---|---|---|
| `explicit_deny` | `does_not_match_trust` | at least one Deny matches |
| `allow_match` | `matches_trust` | an Allow matches and no Deny matches |
| `no_allow_match` | `does_not_match_trust` | neither effect matches |

Every supported result includes `resolution`. Single-statement results add
top-level `effect`; grouped results label each statement's effect. Explicit
denial adds `denied_by` with every matching Deny's source pointer, including
duplicates at separate locations. All statement evidence remains visible,
including matching Allows overridden by a Deny. A statement's `match` describes
applicability, so every check in a matching Deny can be true even though the
policy decision is negative. A Deny-only policy is supported and cannot admit a
context by itself.

```sh
# Experimental matches the broad Allow, but the exact Deny overrides it
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/experimental-main.json; echo $?

# Production still matches the Allow: allow_match, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/prod-main.json; echo $?

# Reversing the statements preserves the decision: explicit_deny, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental-reversed.json --identity testdata/identities/experimental-main.json; echo $?

# Another organization matches neither statement: no_allow_match, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/other-org-main.json; echo $?

# Unsupported Deny condition prevents a resolution: indeterminate, exit 2
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental-unsupported.json --identity testdata/identities/experimental-main.json; echo $?
```

The first command reports `denied_by: ["/Statement/1"]`; the reversed policy
reports `["/Statement/0"]`. Both retain a matching Allow in grouped evidence.
Incomplete Denies, unconditional Denies and negative operators remain outside
the supported subset. Policy and Unicode support checks precede resolution.

## Check an approval contract

Contracts approve exact `providerArn` / `aud` / `sub` tuples. They express an
upper bound on access; approved identities need not be admitted. Empty approved
sets are allowed, contract wildcard characters are literal, and candidate lists
must be nonempty. The required role label must exactly equal the contract role.
Raw policy JSON carries no owning-role metadata, so this user-supplied label
does not authenticate policy ownership in AWS.

```powershell
$role = 'arn:aws:iam::123456789012:role/production-deploy'
$contract = 'testdata/contracts/prod-main.json'
$candidates = 'testdata/candidates/prod-and-experimental.json'

# Narrow: approved production, experimental not admitted; exit 0
.\bin\ghostid.exe check --policy testdata/policies/prod-main.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Broad: admitted experimental is outside the contract; exit 1
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Deny correction: experimental explicitly denied; exit 0
.\bin\ghostid.exe check --policy testdata/policies/org-main-except-experimental.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE
```

The broad example reports `status: "violations_found"` and
`scope: "supplied_candidates"`. Counts are `checked: 2`, `approved_access: 1`,
`violations: 1`, `not_admitted: 0`, and `indeterminate: 0`. Candidate `/1` retains
the experimental tuple, `approved: false`, a complete evaluator result proving
admission, and violation evidence referencing `/approvedIdentities` and matching
Allow `/Statement/0`.

Every row is retained, including duplicates. Indeterminate rows take precedence
over violations in the overall result and exit code; known violations remain
visible. Invalid later rows prevent any partial report. Approved-but-denied
identities are `not_admitted` and do not violate this contract. A wider contract
can approve both supplied identities under the same broad policy.

See [docs/contracts.md](docs/contracts.md) for the exact schemas, role validation,
mixed-result behavior, and all seven credential-free demonstrations.

Add `--format text` to any check command for a readable report. JSON remains the
default; explicit `--format json` produces identical bytes. Text retains every
candidate and all five counts, expands violations and explicit Denies with
literal policy evidence, and shows every unsupported issue for incomplete rows.
Strings use lossless ASCII Go quoting so controls and invisible Unicode cannot
change report structure. See [docs/reporting.md](docs/reporting.md) for the
layout, source references, and both-format demonstrations.

## Generate candidates from an inventory

`generate` reads explicit repositories, contexts, audiences and one provider;
it does not read policies or contracts or infer approval. It emits a raw identity
array that can be saved and passed directly to `check`. Expansion follows
repository/context/audience source order and deduplicates full tuples, retaining
the first occurrence. The cap is 10,000 expanded rows before deduplication.

```text
ghostid generate --inventory testdata/inventories/six-contexts.json
```

The six explicit legacy contexts cover production `main`, `feature/demo`, tag
`v1`, environment `production`, a pull request, and experimental `main`. With
one generated file and the existing production-main contract:

| Policy | Checked | Approved access | Violations | Not admitted | Indeterminate | Exit |
|---|---|---|---|---|---|---|
| exact production main | 6 | 1 | 0 | 5 | 0 | 0 |
| organization main wildcard | 6 | 1 | 1 | 4 | 0 | 1 |
| organization main with experimental Deny | 6 | 1 | 0 | 5 | 0 | 0 |

Experimental candidate `/5` supplies the broad-policy violation and retains the
explicit denial evidence after the correction. Generated arrays do not change
check's `supplied_candidates` scope or its conservative Unicode boundary.

See [docs/inventories.md](docs/inventories.md) for exact input/format rules,
literal examples, and copyable PowerShell and macOS/Linux demonstrations.
PowerShell examples explicitly decode and save UTF-8 after successful generation
so UTF-16 redirection or a failed generation cannot become check input.

## Check a proposed Terraform role

`check-plan` selects one current `hashicorp/aws` managed `aws_iam_role` from
`resource_changes` by exact address and uses only `change.after.assume_role_policy`.
It never invokes Terraform or cloud services, and does not fall back to prior
policy values. Unknown or sensitive consumed values remain incomplete analysis.
Known planned ARNs must equal the declared contract role; unavailable ARNs use
an explicit `declared_role_only` label.

```powershell
.\bin\ghostid.exe check-plan --plan testdata/plans/broad.json --resource aws_iam_role.deploy --contract testdata/contracts/prod-main.json --identities testdata/candidates/prod-and-experimental.json --role arn:aws:iam::123456789012:role/production-deploy --format text
$checkExit = $LASTEXITCODE
$checkExit # 1; experimental candidate /1 is a concrete static counterexample
```

The new versioned envelope preserves the full checker result and distinguishes
outer plan pointers from inner pointers into the decoded policy JSON string.
An unavailable policy uses `check: null`; an errored plan retains usable checker
findings while forcing overall indeterminate. Existing raw commands are unchanged.
These plan fixtures are labeled synthetic offline examples, not actual exports.
See [docs/terraform-plans.md](docs/terraform-plans.md) for classifications, the
exact schema, role-binding limits, safe saved-plan export, and both-format demos.

## Compare policy regressions

`diff` checks both policies against the same fully validated contract and
candidate occurrences. Both complete check results remain in its versioned JSON,
while text leads with transitions and separately labeled before/after evidence.
Unknown outcomes prevent a definitive transition, even for identical policies.

```powershell
$role = 'arn:aws:iam::123456789012:role/production-deploy'
$contract = 'testdata/contracts/prod-main.json'
$candidates = 'testdata/candidates/prod-and-experimental.json'

# Experimental gains access outside the fixed contract; exit 1.
.\bin\ghostid.exe diff --before-policy testdata/policies/prod-main.json `
    --after-policy testdata/policies/org-wildcard-stringlike.json `
    --contract $contract --identities $candidates --role $role --format text
$diffExit = $LASTEXITCODE
$diffExit

# Existing violation is persistent; no new violation, exit 0.
.\bin\ghostid.exe diff --before-policy testdata/policies/org-wildcard-stringlike.json `
    --after-policy testdata/policies/org-wildcard-stringlike.json `
    --contract $contract --identities $candidates --role $role
$diffExit = $LASTEXITCODE
$diffExit
```

The second command retains the after policy's definite violation. Exit 0 is a
regression conclusion and does not establish after-policy compliance. Approved
access losses are informational under the upper-bound contract. Duplicates stay
separate; every comparison is limited to supplied candidates.
See [docs/diff.md](docs/diff.md) for transitions, schemas, source spaces, and
six-context/Unicode demos in both formats and on both platforms.

## Exit codes

| Code | `eval` | `check` | `generate` |
|---|---|---|---|
| 0 | Supported evaluation completed, including explicit denial or no matching Allow | No violations among supplied candidates; all rows supported | Generation completed or help displayed |
| 1 | – | At least one definite violation; all rows supported | – |
| 2 | Policy or wildcard context indeterminate | At least one indeterminate row; known violations retained | – |
| 3 | Input, usage or execution error | Input, usage or execution error; no partial input-analysis report | Usage, inventory, cap, file or output error |

`check-plan` uses the same verdict exits as `check`, with adapter or checker
incompleteness taking precedence over known violations. Selection/binding errors
are exit 3 with no report. It covers one proposed resource, not the whole plan.

`diff` exits 0 for no new violations, 1 for new definite violations, 2 for any
indeterminate transition with known findings retained, and 3 for input, binding,
execution or reporting errors. Persistent violations do not trigger its exit 1.

Results go to stdout as JSON by default. `check`, `check-plan` and `diff` support
`--format text`; format selection does not change verdicts or exit codes.
Diagnostics go to stderr.

## What a result means

- `matches_trust` is a trust-policy match for the one supplied context. It is
  potential access only. It does not prove that a GitHub job can obtain that
  context, that AWS role assumption succeeds, or that any resource is reachable.
- `does_not_match_trust` covers only the supplied context, with `resolution`
  distinguishing explicit denial from no matching Allow. Other identities may
  still be admitted.
- Matching a broad pattern does not enumerate the identities it admits.
- `indeterminate` is neither safe nor vulnerable. No decision was made.
- A check violation is a concrete static witness of admitted, unapproved access
  for a supplied tuple, unverified against AWS. A clean check says only that no
  violations were found among supplied candidates; it is not a global safety
  claim or an exhaustive search.
- A diff identifies changes under fixed intent and a fixed finite candidate set.
  It does not prove either policy globally broader, narrower, equivalent or safe.

The exact supported subset, the classification rules and their limits are in
[docs/supported-semantics.md](docs/supported-semantics.md).

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...

# Optional matcher fuzzing
go test -run '^$' -fuzz=FuzzLike -fuzztime=10s ./internal/policy
```

The CLI tests build the real binary and check its exit codes, stdout and stderr.
