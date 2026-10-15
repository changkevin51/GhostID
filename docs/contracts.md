# Exact approval contracts (Block 5)

[GitHub collection](github-collection.md) can supply inventories for candidate
generation. Discovery is not approval: author contracts independently, review
subject-mode assumptions/coverage, and retain the exact full-tuple rules below.

The optional [AWS collector](aws-collection.md) exports deployed policy files;
contracts remain independently supplied intent. Raw check does not validate
collection manifests, provider metadata or account-wide completeness.

The [CI gate](ci.md) freezes this contract at the exact PR base revision.
Proposed approval changes require separate review and cannot waive regressions.

Block 9's [policy comparison](diff.md) holds this contract and candidate array
fixed on both sides. Its exit 1 concerns newly introduced violations; persistent
violations can remain in the after check while diff exits 0. Existing check
classification, output, and compliance verdict are unchanged.

`ghostid check` compares a supported trust policy with explicit organizational
intent for one declared role and a nonempty list of supplied candidates:

```text
ghostid check --policy <path> --contract <path> --identities <path> --role <role-arn> [--format json|text]
```

A contract is an upper bound on access: only approved identities may be
admitted. It does not require approved identities to be admitted. An approved
identity rejected by an explicit Deny or by no matching Allow is `not_admitted`,
and is not a violation. The existing `eval` command and its result schema and
exit codes are unchanged.

Block 6's [inventory generator](inventories.md) can construct this command's
raw candidate array. Check still retains every supplied row, uses
`supplied_candidates`, and makes no exhaustive/global safety claim. Generating
candidates does not approve them or require new check flags.

Block 7 adds an optional [text report](reporting.md) using the existing result
and parsed policy values. JSON remains the default, with unchanged bytes and
schema. Only exact `json` and `text` formats are accepted; other or empty values
are usage errors (exit 3). Format selection does not change classification or exits.

## Contract input

Block 8's [check-plan adapter](terraform-plans.md) reuses these contracts and
candidate rules for one explicitly selected proposed role. Its new outer
envelope preserves the complete existing check result; raw check output is unchanged.

```json
{
  "version": 1,
  "roleArn": "arn:aws:iam::123456789012:role/production-deploy",
  "approvedIdentities": [
    {
      "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
      "aud": "sts.amazonaws.com",
      "sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
    }
  ]
}
```

All three root fields are required. Unknown fields, wrong types, unsupported
versions, and invalid entries are input errors. `version` accepts the JSON
integer token `1`; `"1"`, `1.0`, and `1e0` are rejected. `approvedIdentities`
must be an array; an empty array explicitly approves nobody. Duplicate approved
tuples are allowed and do not change authorization.

Each identity has exactly the existing three required, nonempty string fields:
`providerArn`, `aud`, and `sub`. Approval requires equality of **all three**.
Comparisons are case-sensitive, untrimmed and unnormalized. `*` and `?` are
literal contract text. The checker does not parse repository, branch, workflow
or environment details from subjects. Identity provider strings retain the
existing identity input rules; the checker adds no provider validation.

The role label uses the basic shape
`arn:<partition>:iam::<12-digit account>:role/<name-with-optional-path>`, following
[AWS IAM ARN forms](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html).
GhostID checks a nonempty partition made of lowercase ASCII letters, digits or
hyphens, exact `iam`, an empty region, twelve ASCII account digits, and a
nonempty role resource that does not end in `/`. The resource must use printable
ASCII without spaces, `*`, or `?`. Paths are allowed. This is a basic shape
check, not a complete validator for AWS names, partitions or deployability.

`--role` must pass the same shape check and equal `contract.roleArn` exactly.
A different role, case difference, or added whitespace is an input error.
**This binding is a consistency check on a user-supplied label. Raw trust JSON
contains no authoritative owning-role metadata; GhostID does not authenticate
that the policy belongs to this role in AWS.**

## Candidate input and complete validation

```json
[
  {
    "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
  },
  {
    "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub": "repo:ghostid-lab/experimental:ref:refs/heads/main"
  }
]
```

The root must be a nonempty array. Every entry uses the same identity rules as
`eval` and contract entries. Duplicate candidates are allowed and kept as
separate rows; all counts refer to rows. Candidate pointers are `/0`, `/1`, etc.

All three JSON inputs use one shared strict decoder: exactly one JSON value,
duplicate keys rejected after unescaping, one optional leading UTF-8 BOM,
U+FFFD rejection (including lossy invalid UTF-8 and unpaired surrogate escapes),
and maximum nesting depth 64. Unknown or malformed check inputs are errors,
not unsupported policy issues. Semantic object traversal uses sorted keys;
arrays retain numeric source order. Errors include original source pointers.

The CLI parses the full policy, then the contract, checks the role binding,
then parses every candidate before evaluating anything. A malformed later
candidate or approved entry returns exit 3, a stderr diagnostic and empty
stdout, even when an earlier candidate would be admitted or violate the
contract. An unsupported policy still requires valid contract, binding and
candidate inputs before an indeterminate report can be produced.

## Classification and precedence

Every candidate is evaluated by the existing policy evaluator. Its global
support checks, Unicode limits, Allow/Deny precedence and source evidence are
preserved. Approved candidates are evaluated too; approval cannot bypass an
indeterminate policy or Unicode context.

| Policy decision | Approved full tuple | Candidate status |
|---|---|---|
| `matches_trust` | yes | `approved_access` |
| `matches_trust` | no | `violation` |
| `does_not_match_trust` | either | `not_admitted` |
| `indeterminate` | either | `indeterminate` |

Only definite admission of an unapproved tuple is a violation. A nonapproved
tuple alone is insufficient. Denied unapproved candidates and denied approved
candidates are both `not_admitted`; their evaluator results distinguish
`explicit_deny` from `no_allow_match`.

| Check exit | Overall status | Meaning |
|---|---|---|
| 0 | `no_violations_found` | all rows supported; no violations among supplied candidates |
| 1 | `violations_found` | all rows supported; at least one violation |
| 2 | `indeterminate` | at least one indeterminate row; known violations retained |
| 3 | no report | input, usage or execution error; diagnostic on stderr |

Precedence is input/execution error, then indeterminate, then violation, then
no violation. Processing never stops at the first violation or indeterminate
row. One definite violation plus one indeterminate row yields exit 2 and
nonzero counts for both. Supported explicit denial is a completed evaluation;
it does not produce an indeterminate check by itself.

## Exact report schema

For the default or explicit `--format json`, stdout contains exactly one JSON
object; exits 0, 1 and 2 have empty stderr in either format.
Fields appear in the order below. Evidence retains source pointers and the
existing evaluator diagnostics; supplied identities are concrete witnesses.

| Top-level field | Meaning |
|---|---|
| `status` | one of the three overall statuses above |
| `scope` | always `supplied_candidates` |
| `roleArn` | the contract role, exactly equal to the declared target |
| `counts` | all five integer fields below, including zeros |
| `candidates` | one ordered result per supplied row |

`counts` contains `checked`, `approved_access`, `violations`, `not_admitted`,
and `indeterminate`, in that order. The latter four sum to `checked`.

| Candidate field | Meaning |
|---|---|
| `pointer` | source pointer in the candidate input |
| `identity` | `{providerArn, aud, sub}` for the supplied row |
| `approved` | boolean, always present; true only for an exact approved tuple |
| `status` | `approved_access`, `violation`, `not_admitted`, or `indeterminate` |
| `evaluation` | the complete existing `eval` result, with its `supplied_identity` scope |
| `violation` | present only for a definite violation |

`violation` contains, in order:

- `roleArn`: declared target, repeated to identify the finding.
- `contract_pointer`: `/approvedIdentities` in the contract input.
- `allowed_by`: every matching Allow statement pointer, in numeric source order.
- `reason`: concise static explanation that the policy admits the candidate and
  no approved full tuple matched, with an explicit unverified-against-AWS limit.

The parent row supplies the candidate pointer and complete offending identity.
`approved: false` records that no approved full tuple matched. `allowed_by` is
derived from the evaluator's evidence, never from a second trust matcher. The
nested evaluation preserves flat/grouped checks, alternative indices, effects,
resolution, denial pointers and unsupported issues exactly as `eval` does.
Pointers reference their respective input files: candidate, contract or policy.

For the broad organization policy and production-only contract, the experimental
row includes this violation object:

```json
{
  "roleArn": "arn:aws:iam::123456789012:role/production-deploy",
  "contract_pointer": "/approvedIdentities",
  "allowed_by": ["/Statement/0"],
  "reason": "supplied identity is admitted by the supported trust policy but no approved full tuple matches (static analysis; not verified against AWS)"
}
```

Its parent has `pointer: "/1"`, `approved: false`, `status: "violation"`, the
experimental identity, and a full evaluation with `matches_trust` /
`allow_match`. Overall status is `violations_found`, with counts
`{checked: 2, approved_access: 1, violations: 1, not_admitted: 0, indeterminate: 0}`.

Identical inputs and reordered JSON object keys produce byte-identical output.
Candidate arrays retain source order, including duplicates and indices 2 before
10. Reordering candidates preserves overall status and semantic findings while
changing row indices and report order. It does not promise identical bytes.

## Credential-free demonstration

In PowerShell, after building `bin/ghostid.exe`:

```powershell
$role = 'arn:aws:iam::123456789012:role/production-deploy'
$contract = 'testdata/contracts/prod-main.json'
$candidates = 'testdata/candidates/prod-and-experimental.json'

# Narrow policy: production approved, experimental not admitted; exit 0
.\bin\ghostid.exe check --policy testdata/policies/prod-main.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Broad policy: experimental admitted outside contract; exit 1
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Exact Deny corrects experimental access; exit 0
.\bin\ghostid.exe check --policy testdata/policies/org-main-except-experimental.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Approved-but-denied experimental is not an upper-bound violation; exit 0
.\bin\ghostid.exe check --policy testdata/policies/org-main-except-experimental.json --contract testdata/contracts/prod-and-experimental.json --identities $candidates --role $role
$LASTEXITCODE

# Unsupported policy does not pass; exit 2
.\bin\ghostid.exe check --policy testdata/policies/stringnotlike.json --contract $contract --identities $candidates --role $role
$LASTEXITCODE

# Widening explicit approval admits both supplied rows; exit 0
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract testdata/contracts/prod-and-experimental.json --identities $candidates --role $role
$LASTEXITCODE

# A violation and a Unicode indeterminate row both remain visible; exit 2
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract $contract --identities testdata/candidates/prod-experimental-unicode.json --role $role
$LASTEXITCODE
```

## Limits

Exit 0 means **no violations found among these supplied candidates**. It does
not prove that every identity the policy admits is approved. A broad policy is
not automatically a violation: it depends on the exact contract and supplied
contexts. An offending candidate is already a concrete static witness; GhostID
does not generate candidates during a check or claim an exhaustive real identity
inventory. The separate inventory generator constructs an explicit finite set.

Neither admission nor a violation establishes authentic token issuance,
workflow execution rights, attacker control, AWS role assumption or resource
access. No JWT processing, live verification, integrations, subject parsing,
wildcard contracts, policy rewriting, generated remediation, severity labels,
availability assertions or multi-role analysis are added.


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
