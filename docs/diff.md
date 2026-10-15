# Fixed-input policy comparisons (Block 9)

For [GitHub-collected inventories](github-collection.md), review coverage and
generate once. Freeze that one candidate array and independent contract for both
policies; do not recollect or regenerate separate before/after candidate sets.

The optional [AWS collector](aws-collection.md) can supply selected deployed
before/after raw policies. Verify collection status and file hashes separately;
diff neither authenticates manifests nor reconciles missing collection scope.
Use exactly the same independent contract and candidate bytes on both sides.

Block 10's [CI gate](ci.md) invokes this unchanged command with exact PR
revisions and fixed base approval/candidates. Persistent findings still do not
trigger regression exit 1. It is separate developer orchestration.

```text
ghostid diff --before-policy <before.json> --after-policy <after.json> --contract <contract.json> --identities <candidates.json> --role <role-arn> [--format json|text]
```

Compare two raw trust policies under **one fixed approval contract, one fixed
nonempty candidate array, and one declared role**. The comparison calls the
existing checker twice and retains both complete results. It classifies recorded
admission outcomes, not JSON text, English reasons, statement locations, or
approximate wildcard breadth.

JSON is the default. Omitted format and explicit `--format json` produce identical
bytes. Only exact `json` and `text` are accepted. Help returns 0, with usage on
stderr and empty stdout. Successful analyses have empty stderr in either format.

## Validation and fixed intent

Parse the entire before policy, entire after policy, full contract, declared-role
binding, then every candidate before evaluating either side. An unsupported
policy cannot hide a malformed later input. Input errors yield exit 3 and no
analysis report. Every parser reuses the [strict decoder and supported policy
subset](supported-semantics.md), including duplicate-key, trailing-data, BOM,
depth, Unicode, statement-local coverage, and completeness rules.

Approval is the same case-sensitive, untrimmed full `providerArn AND aud AND sub`
tuple on both sides. The [contract](contracts.md) is an upper bound: approved
identities gaining or losing access are informational changes, not violations.
The role must pass existing shape validation and exactly equal the contract
role. Both raw policies are user-declared for that role; ownership in AWS is
unverified.

Candidate rows stay in original source order, including duplicate occurrences.
An [inventory](inventories.md) can generate the shared array beforehand. Diff
does not generate candidates, reconcile candidate sets, or change approval.
Inconsistent internal alignment, approval flags, enums, counts, or statuses is
an execution/reporting error rather than an invented transition.

## Transition rules

| Before decision | After decision | `access_change` |
|---|---|---|
| `does_not_match_trust` | `matches_trust` | `access_added` |
| `matches_trust` | `does_not_match_trust` | `access_removed` |
| `matches_trust` | `matches_trust` | `unchanged_admitted` |
| `does_not_match_trust` | `does_not_match_trust` | `unchanged_not_admitted` |
| Either side `indeterminate` | Any | `indeterminate` |

Explicit denial and no matching Allow both mean nonadmission for transitions.
Their original `explicit_deny`/`no_allow_match` resolutions and evidence remain
distinct. A change between these resolutions does not add access. Statement or
alternative permutations can change evidence pointers without creating a
regression.

For fully supported rows:

| Before candidate status | After candidate status | `violation_change` |
|---|---|---|
| `not_admitted` | `violation` | `new_violation` |
| `violation` | `not_admitted` | `resolved_violation` |
| `violation` | `violation` | `persistent_violation` |
| Other valid supported pair | | `no_violation` |

If either side is indeterminate, **both transition fields are indeterminate**.
A known violation on the other side stays visible in its complete check result.
Unknown before plus known after violation is not proven new or persistent;
known before plus unknown after is not proven resolved. Identical unsupported
policies are still incomplete comparisons.

## Regression verdict and version 1 JSON

| Exit | `status` | Meaning |
|---|---|---|
| 0 | `no_new_violations_found` | All transitions supported; no new violations among supplied candidates |
| 1 | `new_violations_found` | All transitions supported; at least one new violation |
| 2 | `indeterminate` | At least one unknown transition; known new violations and other findings retained |
| 3 | No report | Usage, input, binding, execution, rendering, or output failure |

Help also returns 0. Error precedence is 3, then 2, then 1, then 0. **Persistent
violations do not trigger diff exit 1.** Broad policy compared to itself can
exit 0 while its after check still has a violation. No new violations is a
regression conclusion, not after-policy compliance. Use `check` to assess the
after policy against the contract among the supplied candidates.

All envelope fields are present in this order:

| Field | Type / meaning |
|---|---|
| `version` | Integer `1` |
| `status` | One of the three statuses above |
| `scope` | String `supplied_candidates` |
| `roleArn` | Fixed contract role string |
| `sources` | Object described below |
| `counts` | All ten integer counters below, including zeros |
| `before` | Complete unchanged before `check.Result` object |
| `after` | Complete unchanged after `check.Result` object |
| `changes` | One ordered transition object per supplied occurrence |

`sources` contains required strings `before_policy`, `after_policy`, `contract`,
`identities`, in that order. Values are exact CLI argument labels, with no path
resolution or rewriting.

`counts` contains, in order: `compared`, `access_added`, `access_removed`,
`unchanged_admitted`, `unchanged_not_admitted`, `indeterminate`, `new_violations`,
`resolved_violations`, `persistent_violations`, `no_violation`.

```text
access_added + access_removed + unchanged_admitted
+ unchanged_not_admitted + indeterminate = compared

new_violations + resolved_violations + persistent_violations
+ no_violation + indeterminate = compared
```

Do not assume new plus persistent equals the after check's violation count:
after can have a known violation whose before outcome is unknown.

Each change contains required fields `pointer` (string), `identity` (the existing
`providerArn`, `aud`, `sub` string object), `approved` (Boolean), `access_change`
and `violation_change` (the exact enum strings above), in that order. The change
row does not duplicate policy evidence. Both nested checks retain every row,
count, status, resolution, Allow/Deny pointer, alternative, unsupported issue,
and definite violation under the [existing checker schema](contracts.md).

For narrow to broad with six candidates, `changes[5]` is:

```json
{
  "pointer": "/5",
  "identity": {
    "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub": "repo:ghostid-lab/experimental:ref:refs/heads/main"
  },
  "approved": false,
  "access_change": "access_added",
  "violation_change": "new_violation"
}
```

Its comparison counts are:

```json
{
  "compared": 6,
  "access_added": 1,
  "access_removed": 0,
  "unchanged_admitted": 1,
  "unchanged_not_admitted": 4,
  "indeterminate": 0,
  "new_violations": 1,
  "resolved_violations": 0,
  "persistent_violations": 0,
  "no_violation": 5
}
```

These are excerpts; actual JSON contains the complete versioned envelope.
Identical inputs and reordered object keys give identical bytes. Candidate
permutations preserve classifications and verdict but change source indices and
report order. Counts include duplicates; no universal policy relation follows.

## Text and separate source spaces

Text begins with regression status, scope, declared role, all four source
labels, both count partitions, and both original check statuses and definite
violation counts. Its summary is one of:

- `New definite violations introduced among supplied candidates: N.`
- `No new violations found among supplied candidates.`
- `Comparison incomplete; definite new violations found among supplied candidates: N.`

For narrow to broad using the saved six-context array, the complete header is:

```text
GhostID diff
status: new_violations_found
scope: supplied_candidates
roleArn (declared): "arn:aws:iam::123456789012:role/production-deploy"
before_policy: "testdata/policies/prod-main.json"
after_policy: "testdata/policies/org-wildcard-stringlike.json"
contract: "testdata/contracts/prod-main.json"
identities: "bin/generated-six.json"
access counts: compared=6 access_added=1 access_removed=0 unchanged_admitted=1 unchanged_not_admitted=4 indeterminate=0
violation counts: new_violations=1 resolved_violations=0 persistent_violations=0 no_violation=5 indeterminate=0
before check: status=no_violations_found definite_violations=0
after check: status=violations_found definite_violations=1
summary: New definite violations introduced among supplied candidates: 1.
regression note: Only new definite violations trigger exit 1; a no-new result does not establish after-policy compliance.
remaining violations: after=1 persistent=0 (persistent violations do not trigger diff exit 1).
limits: Fixed contract and finite supplied candidates only; no global policy relationship or proof of token issuance, workflow reachability, attacker control, AWS role assumption or resource access.
role note: Both raw policies are user-declared for this role; AWS ownership is unverified.
references: candidate=identities; contract=contract; before policy=before_policy; after policy=after_policy.
strings: ASCII Go-quoted literals; escapes preserve original strings.
```

When after violations remain, the header includes:

```text
regression note: Only new definite violations trigger exit 1; a no-new result does not establish after-policy compliance.
remaining violations: after=1 persistent=1 (persistent violations do not trigger diff exit 1).
```

That remaining-violations line also appears for known after violations with
indeterminate transitions; they are not silently labeled persistent.

Each candidate has a complete tuple, approval membership, transitions, and
before/after statuses and decisions:

```text
candidate "/5": approved=false access_change=access_added violation_change=new_violation
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"
  before: status=not_admitted decision=does_not_match_trust resolution=no_allow_match
  after: status=violation decision=matches_trust resolution=allow_match
```

Resolution is omitted only for an indeterminate side. All rows, including
unchanged and duplicates, are retained. Then complete existing [text reports](reporting.md)
are indented under separate labels:

```text
before evidence (policy="testdata/policies/prod-main.json"; policy pointers refer only to before_policy):
  GhostID check
  ...
after evidence (policy="testdata/policies/org-wildcard-stringlike.json"; policy pointers refer only to after_policy):
  GhostID check
  ...
overall diff status: new_violations_found
```

The ellipses above abbreviate complete side reports. Before rejection and after
admission remain identifiable; persistent violations have both admission proofs;
Deny corrections retain the after Deny evidence. Incomplete transitions retain
both sides' available findings and unsupported reasons. Compact no-Allow-match
rows keep their decision/resolution; detailed unsuccessful checks remain in JSON.

- Candidate `/0`, `/1`, etc. refer to the shared identities input, including a
  saved generated array. No inventory provenance is invented.
- Contract `/approvedIdentities` refers to the single contract.
- Before policy pointers refer only to `--before-policy`; after pointers refer
  only to `--after-policy`. Equal pointer strings do not imply equal values.

Rendering reuses recorded evidence and joins each policy's literals separately;
it does not rematch, interpret subjects, or parse English reasons. All displayed
input strings use lossless ASCII Go quoted literals, including escapes for
Unicode, controls, and invisible formatting characters. Reports use LF endings,
one final newline, and no timestamps, colors, filters, or wrapping.

Validation and complete buffered rendering/encoding precede writing. Rendering
errors have empty stdout. An output-device failure returns 3 but can have accepted
a prefix; short writes are detected in both diff formats.

## Credential-free demonstrations

Use the existing six-context and Unicode inventories, production-main contract,
and role. Expanded approval uses `prod-and-experimental.json` on both sides.
All omitted counters below are zero.

| Before → after | Inputs | Nonzero comparison counts | Exit |
|---|---|---|---|
| Production → organization wildcard | Production contract / six | compared 6; added 1; unchanged admitted 1; unchanged not admitted 4; new 1; no violation 5 | 1 |
| Wildcard → Deny correction | Production / six | compared 6; removed 1; unchanged admitted 1; unchanged not admitted 4; resolved 1; no violation 5 | 0 |
| Wildcard → same wildcard | Production / six | compared 6; unchanged admitted 2; unchanged not admitted 4; persistent 1; no violation 5 | 0 |
| Production → same production | Production / six | compared 6; unchanged admitted 1; unchanged not admitted 5; no violation 6 | 0 |
| Production → wildcard | Expanded / six | compared 6; added 1; unchanged admitted 1; unchanged not admitted 4; no violation 6 | 0 |
| Wildcard → production | Expanded / six | compared 6; removed 1; unchanged admitted 1; unchanged not admitted 4; no violation 6 | 0 |
| Unsupported → same unsupported | Production / six | compared 6; indeterminate 6 | 2 |
| Production → wildcard | Production / Unicode | compared 3; added 1; unchanged admitted 1; indeterminate 1; new 1; no violation 1 | 2 |
| Unsupported → wildcard | Production / six | compared 6; indeterminate 6; after retains one definite violation | 2 |
| Wildcard → unsupported | Production / six | compared 6; indeterminate 6; before retains one definite violation | 2 |
| Production → malformed | Production / six | No report | 3 |

Experimental is `/5` in six contexts, and `/2` in the Unicode array. Unicode
`/1` stays incomplete under the wildcard. Deny correction references after
`/Statement/1`. The broad-policy self-comparison exits 0 while a separate after
check exits 1.

### Windows PowerShell

Run from the repository root. Saving only after successful generation, with
explicit UTF-8 encoding, avoids Windows PowerShell's UTF-16 redirection default.

```powershell
$env:Path = "C:\Program Files\Go\bin;$env:Path"
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }

function Save-GhostCandidates([string]$InventoryPath, [string]$CandidatePath) {
    $encodingBefore = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $jsonLines = & .\bin\ghostid.exe generate --inventory $InventoryPath
        $generateExit = $LASTEXITCODE
        if ($generateExit -ne 0) { throw "Generation failed: exit $generateExit" }
        [IO.File]::WriteAllText(
            $CandidatePath, ($jsonLines -join "`n") + "`n",
            [Text.UTF8Encoding]::new($false)
        )
    } finally { [Console]::OutputEncoding = $encodingBefore }
}

$role = 'arn:aws:iam::123456789012:role/production-deploy'
$contract = 'testdata/contracts/prod-main.json'
$expanded = 'testdata/contracts/prod-and-experimental.json'
$six = 'bin/generated-six.json'
$unicode = 'bin/generated-unicode.json'

Save-GhostCandidates 'testdata/inventories/six-contexts.json' `
    (Join-Path (Get-Location) $six)
Save-GhostCandidates 'testdata/inventories/unicode-boundary.json' `
    (Join-Path (Get-Location) $unicode)

function Invoke-GhostDiff(
    [string]$Before, [string]$After,
    [string]$ContractPath, [string]$CandidatePath, [int]$Expected
) {
    foreach ($format in @('json', 'text')) {
        .\bin\ghostid.exe diff `
            --before-policy "testdata/policies/$Before.json" `
            --after-policy "testdata/policies/$After.json" `
            --contract $ContractPath --identities $CandidatePath `
            --role $role --format $format
        $diffExit = $LASTEXITCODE
        if ($diffExit -ne $Expected) { throw "Unexpected diff exit $diffExit" }
        "before=$Before after=$After format=$format exit=$diffExit"
    }
}

Invoke-GhostDiff prod-main org-wildcard-stringlike $contract $six 1
Invoke-GhostDiff org-wildcard-stringlike org-main-except-experimental $contract $six 0
Invoke-GhostDiff org-wildcard-stringlike org-wildcard-stringlike $contract $six 0
Invoke-GhostDiff prod-main prod-main $contract $six 0
Invoke-GhostDiff prod-main org-wildcard-stringlike $expanded $six 0
Invoke-GhostDiff org-wildcard-stringlike prod-main $expanded $six 0
Invoke-GhostDiff stringnotlike stringnotlike $contract $six 2
Invoke-GhostDiff prod-main org-wildcard-stringlike $contract $unicode 2
Invoke-GhostDiff stringnotlike org-wildcard-stringlike $contract $six 2
Invoke-GhostDiff org-wildcard-stringlike stringnotlike $contract $six 2
Invoke-GhostDiff prod-main malformed $contract $six 3

# The unchanged broad policy still violates the contract.
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json `
    --contract $contract --identities $six --role $role
$afterCheckExit = $LASTEXITCODE
if ($afterCheckExit -ne 1) { throw "Unexpected after-check exit $afterCheckExit" }
"after check exit=$afterCheckExit"
```

### macOS / Linux

Conditional calls preserve expected verdict exits under `set -e`.

```sh
go build -o bin/ghostid ./cmd/ghostid || exit "$?"

save_candidates() {
  if generated=$(./bin/ghostid generate --inventory "$1"); then
    printf '%s\n' "$generated" > "$2" || return "$?"
  else
    code=$?
    printf 'Generation failed: exit %s\n' "$code" >&2
    return "$code"
  fi
}

role=arn:aws:iam::123456789012:role/production-deploy
contract=testdata/contracts/prod-main.json
expanded=testdata/contracts/prod-and-experimental.json
six=bin/generated-six.json
unicode=bin/generated-unicode.json

save_candidates testdata/inventories/six-contexts.json "$six" || exit "$?"
save_candidates testdata/inventories/unicode-boundary.json "$unicode" || exit "$?"

run_diff() {
  for format in json text; do
    if ./bin/ghostid diff \
      --before-policy "testdata/policies/$1.json" \
      --after-policy "testdata/policies/$2.json" \
      --contract "$3" --identities "$4" --role "$role" --format "$format"; then
      code=0
    else
      code=$?
    fi
    [ "$code" -eq "$5" ] || return 3
    printf 'before=%s after=%s format=%s exit=%s\n' "$1" "$2" "$format" "$code"
  done
}

run_diff prod-main org-wildcard-stringlike "$contract" "$six" 1 || exit "$?"
run_diff org-wildcard-stringlike org-main-except-experimental "$contract" "$six" 0 || exit "$?"
run_diff org-wildcard-stringlike org-wildcard-stringlike "$contract" "$six" 0 || exit "$?"
run_diff prod-main prod-main "$contract" "$six" 0 || exit "$?"
run_diff prod-main org-wildcard-stringlike "$expanded" "$six" 0 || exit "$?"
run_diff org-wildcard-stringlike prod-main "$expanded" "$six" 0 || exit "$?"
run_diff stringnotlike stringnotlike "$contract" "$six" 2 || exit "$?"
run_diff prod-main org-wildcard-stringlike "$contract" "$unicode" 2 || exit "$?"
run_diff stringnotlike org-wildcard-stringlike "$contract" "$six" 2 || exit "$?"
run_diff org-wildcard-stringlike stringnotlike "$contract" "$six" 2 || exit "$?"
run_diff prod-main malformed "$contract" "$six" 3 || exit "$?"

if ./bin/ghostid check \
  --policy testdata/policies/org-wildcard-stringlike.json \
  --contract "$contract" --identities "$six" --role "$role"; then
  after_check_exit=0
else
  after_check_exit=$?
fi
[ "$after_check_exit" -eq 1 ] || exit 3
printf 'after check exit=%s\n' "$after_check_exit"
```

## Boundaries

The comparison covers only supplied candidates and supported semantics. It does
not establish a global broader/narrower/equivalent/safe relationship, authentic
token issuance, workflow reachability, attacker control, AWS role assumption,
or resource access. Subjects remain opaque strings.

No saved-report parsing, baseline storage, Git history, automatic baseline,
separate intent/candidate sets, policy merging, multi-role analysis, solving,
SARIF, severity/remediation, or live collection is included in the diff command.
Git revision acquisition and CI collection are provided separately by the
[Block 10 helper](ci.md).
[Check-plan](terraform-plans.md) remains unchanged; diff has no Terraform input
or lifecycle mode. Future adapters may call the pure parsed-policy comparison
core, but no such adapter is implemented here.


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
