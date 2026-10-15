# Offline context inventories (Block 6)

The optional [GitHub collector](github-collection.md) exports this unchanged
schema from explicitly selected metadata and qualified subject modes. Review
collection readiness/provenance first; partial inventories reduce coverage.
Generation remains offline and does not establish token-producing reachability.

[AWS collection](aws-collection.md) does not create or infer inventories from
trust patterns. Supply these independent generated candidate bytes to offline
checks/diffs of individually selected exported policies.

The [CI gate](ci.md) generates once from the PR base inventory and supplies the
same candidate bytes to both comparisons. Proposed inventory changes cannot
remove coverage; expanded coverage needs a separate current-policy review.

[Diff](diff.md) accepts the same saved generated array for both raw policies.
Generation rules stay unchanged; diff retains every supplied occurrence and
does not reconcile separate inventories or automatically generate candidates.

```text
ghostid generate --inventory <path>
```

Generation uses only explicit inventory contents. It does not read a policy or
contract, infer approval, select matching identities, or invent contexts. Output
is one nonempty raw identity array accepted by the existing `check` command.

The same saved array can be supplied to [check-plan](terraform-plans.md) for one
selected proposed Terraform role. Inventory generation and provenance remain
unchanged; neither checker automatically invokes generation.

## Input schema and local rules

```json
{
  "version": 1,
  "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
  "audiences": ["sts.amazonaws.com"],
  "repositories": [
    {
      "owner": "ghostid-lab",
      "name": "production-deploy",
      "subjectFormat": "legacy",
      "contexts": [
        { "kind": "branch", "name": "main" },
        { "kind": "branch", "name": "feature/demo" },
        { "kind": "tag", "name": "v1" },
        { "kind": "environment", "name": "production" },
        { "kind": "pull_request" }
      ]
    },
    {
      "owner": "ghostid-lab",
      "name": "experimental",
      "subjectFormat": "legacy",
      "contexts": [{ "kind": "branch", "name": "main" }]
    }
  ]
}
```

This is `testdata/inventories/six-contexts.json`. All four root fields and all
four repository fields shown above are required. `version` accepts only the
JSON integer token `1`; `"1"`, `1.0`, `1e0` and other versions are errors.
`audiences`, `repositories`, and every `contexts` array must be nonempty.

`subjectFormat` must explicitly be `legacy` or `immutable`. Immutable mode also
requires `ownerId` and `repositoryId`, for example `"123456"` and `"456789"`.
IDs are canonical positive decimal **strings**: first digit `1`–`9`, then only
`0`–`9`. They are not converted to machine integers, so long IDs retain every
digit. JSON numbers, zero, leading zeros, signs, whitespace, decimals and
exponents are rejected. Both ID fields are rejected in legacy mode, even if null.

Each branch/tag/environment context requires exactly `kind` and `name`.
`pull_request` requires exactly `kind`. Unknown fields, missing fields, wrong
types, nulls, empty required strings, unknown modes/kinds, and contradictory
context fields are errors. There is no default format, fallback or implicit
`main` context.

Local shape rules:

- Provider shape reuses the unchanged policy predicate:
  `arn:<nonempty partition>:iam::<12 ASCII account digits>:oidc-provider/token.actions.githubusercontent.com`.
- Owner/repository names are nonempty ASCII components without whitespace,
  controls, DEL, or `/`, `:`, `@`, `*`, `?`. Other punctuation, percent text
  and case remain literal.
- Context names are nonempty raw strings without Unicode control characters.
  Accepted Unicode and whitespace remain unchanged. Branch/tag names are short
  names: literal leading `refs/` is rejected because the generator supplies the
  prefix. Slash-bearing short names are supported. Environments have no ref-prefix
  restriction. Names are metadata, not preassembled subjects.
- Audiences are explicit nonempty literal strings under the shared JSON string
  rules. No URL validation, trimming, case conversion or default applies.
- Context/audience `*` and `?` characters are literal data, not inventory patterns.
  No percent decoding or Unicode normalization occurs.

These are local boundaries, not complete GitHub-name/Git-ref validation or proof
that resources/configuration exist. The shared strict decoder rejects duplicate
keys after unescaping, trailing data, U+FFFD (including invalid UTF-8/unpaired
surrogates), and nesting over 64 levels; it accepts one leading UTF-8 BOM.
Validate the entire inventory before emission, including later repositories and
contexts. Errors retain inventory pointers such as `/repositories/1/contexts/1/name`.
Format/kind discriminators select exact field sets; unknown keys use sorted
order and array items retain numeric source order.

## Subject construction

The [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)
documents context suffixes, colon replacement and immutable name/ID prefixes.
GitHub's immutable examples show branch subjects; combining the same prefix with
the four context suffixes is GhostID's explicit construction rule here.

| Mode | Kind / raw name | Literal subject |
|---|---|---|
| legacy | branch `main` | `repo:ghostid-lab/production-deploy:ref:refs/heads/main` |
| legacy | tag `v1` | `repo:ghostid-lab/production-deploy:ref:refs/tags/v1` |
| legacy | environment `Production:V1` | `repo:ghostid-lab/production-deploy:environment:Production%3AV1` |
| legacy | pull request | `repo:ghostid-lab/production-deploy:pull_request` |
| immutable | branch `main` | `repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main` |
| immutable | tag `v1` | `repo:ghostid-lab@123456/production-deploy@456789:ref:refs/tags/v1` |
| immutable | environment `Production:V1` | `repo:ghostid-lab@123456/production-deploy@456789:environment:Production%3AV1` |
| immutable | pull request | `repo:ghostid-lab@123456/production-deploy@456789:pull_request` |

Replace only metadata colons with uppercase `%3A`. Preserve slash, case,
Unicode, whitespace and existing percent text. Branch `feature/demo` becomes
`:ref:refs/heads/feature/demo`; environment `A:B` and raw literal `A%3AB` both
construct `:environment:A%3AB`. No general URL encoder or invented percent
escaping is used.

Contexts select subject forms, not workflows. Environment jobs use environment
form; no-environment PRs use `pull_request`. There is no environment × branch ×
event product. Select the mode explicitly rather than infer it from age or
names. The [GitHub AWS guide](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
uses `sts.amazonaws.com` for the official AWS action; it is not a universal
GitHub audience default. Custom templates, reusable-workflow claims, Enterprise
Server variants and extra JWT claims are outside generation. Unknown modes
fail; exact custom-subject candidates can still be supplied directly to `check`.

## Ordering, deduplication and cap

Expand in repository order, then context order, then audience order. Each
combination produces `{providerArn, aud, sub}`. Deduplicate identical full tuples
and retain the first occurrence. Different audiences remain separate even when
subjects match. No unsafe delimiter keys or unordered map iteration determine
output. Repeated input and reordered JSON object keys produce identical bytes;
array permutations may change order but preserve the tuple set.

The local maximum is **10,000 expanded rows before deduplication**:
`len(audiences) × sum(len(repository.contexts))`. Duplicates count toward this
cap. Exactly 10,000 succeeds; over-limit input is an error, never truncated or
sampled. Division and bounded subtraction precede multiplication to avoid
integer overflow. Parsing completes before the size check. This is not an AWS
or GitHub limit. `check` still retains duplicates in manually supplied arrays.

## Output, exits and source spaces

Output is one nonempty raw JSON array with only `providerArn`, `aud`, `sub` in
every row. No envelope, approval label, verdict or provenance field is added.
Exit 0 means success or help; exit 3 means usage, inventory, cap, file or output
error. Generation has no security exits 1 or 2. Invalid inventory yields a stderr
diagnostic and empty stdout; successful generation has empty stderr. Unknown
flags, missing `--inventory` and positional extras are errors.

Inventory error pointers refer to inventory input. Check candidate pointers
`/0`, `/1`, etc. refer to rows of the saved generated array, not inventory
repository/context locations. Check keeps `supplied_candidates` scope, its
existing schema and all deny/Unicode completeness behavior. Accepted Unicode
contexts are retained even when a later wildcard evaluation is indeterminate.

Add `--format text` to check a saved array with readable counterexample, denial,
and unsupported evidence. Candidate references still name this saved file.
[Reporting examples](reporting.md) show both formats with the same generated
six-context and Unicode arrays; generation output remains JSON only.

## Credential-free demonstration

Use the same six-row output and production-main contract for these comparisons:

| Policy | Checked | Approved access | Violations | Not admitted | Indeterminate | Exit |
|---|---|---|---|---|---|---|
| `prod-main.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `org-wildcard-stringlike.json` | 6 | 1 | 1 | 4 | 0 | 1 |
| `org-main-except-experimental.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `stringnotlike.json` | 6 | 0 | 0 | 0 | 6 | 2 |

Experimental candidate `/5` is the broad-policy violation. After correction it
is `not_admitted / explicit_deny`, with `denied_by: ["/Statement/1"]` and the
matching Allow still visible.

### Windows PowerShell

Use explicit native UTF-8 decoding and file encoding; Windows PowerShell's
default `>`/`Out-File` can write UTF-16. Save stdout only after exit 0. The helper
throws on failure so a stale or empty file cannot become a successful check input.

```powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }

function Save-GhostCandidates([string]$InventoryPath, [string]$CandidatePath) {
    $encodingBefore = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $jsonLines = & .\bin\ghostid.exe generate --inventory $InventoryPath
        $generateExit = $LASTEXITCODE
        if ($generateExit -ne 0) { throw "Generation failed: exit $generateExit" }
        [IO.File]::WriteAllText($CandidatePath, ($jsonLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    } finally {
        [Console]::OutputEncoding = $encodingBefore
    }
}

$candidates = Join-Path (Get-Location) 'bin/generated-six.json'
$contract = 'testdata/contracts/prod-main.json'
$role = 'arn:aws:iam::123456789012:role/production-deploy'
Save-GhostCandidates 'testdata/inventories/six-contexts.json' $candidates

.\bin\ghostid.exe check --policy testdata/policies/prod-main.json --contract $contract --identities $candidates --role $role
$checkExit = $LASTEXITCODE
$checkExit # 0
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract $contract --identities $candidates --role $role
$checkExit = $LASTEXITCODE
$checkExit # 1
.\bin\ghostid.exe check --policy testdata/policies/org-main-except-experimental.json --contract $contract --identities $candidates --role $role
$checkExit = $LASTEXITCODE
$checkExit # 0
.\bin\ghostid.exe check --policy testdata/policies/stringnotlike.json --contract $contract --identities $candidates --role $role
$checkExit = $LASTEXITCODE
$checkExit # 2

$immutable = Join-Path (Get-Location) 'bin/generated-immutable.json'
Save-GhostCandidates 'testdata/inventories/immutable-contexts.json' $immutable
Get-Content -LiteralPath $immutable -Encoding UTF8

# Approved main /0 + Unicode indeterminate /1 + experimental violation /2
$unicodeCandidates = Join-Path (Get-Location) 'bin/generated-unicode.json'
Save-GhostCandidates 'testdata/inventories/unicode-boundary.json' $unicodeCandidates
.\bin\ghostid.exe check --policy testdata/policies/org-wildcard-stringlike.json --contract $contract --identities $unicodeCandidates --role $role
$checkExit = $LASTEXITCODE
$checkExit # 2; checked 3, approved_access 1, violations 1, indeterminate 1

.\bin\ghostid.exe generate --inventory testdata/inventories/invalid-later-context.json
$generateExit = $LASTEXITCODE
$generateExit # 3; empty stdout and diagnostic; no analysis follows
```

### macOS / Linux

Native JSON is UTF-8. Capture successful stdout before saving it. Conditional
verdict calls work even under `set -e` when check exits 1 and 2 are expected.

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

candidates=bin/generated-six.json
contract=testdata/contracts/prod-main.json
role=arn:aws:iam::123456789012:role/production-deploy
save_candidates testdata/inventories/six-contexts.json "$candidates" || exit "$?"

for policy in prod-main org-wildcard-stringlike org-main-except-experimental stringnotlike; do
  if ./bin/ghostid check --policy "testdata/policies/$policy.json" --contract "$contract" --identities "$candidates" --role "$role"; then code=0; else code=$?; fi
  printf 'check exit: %s\n' "$code" # 0, 1, 0, 2
done

save_candidates testdata/inventories/immutable-contexts.json bin/generated-immutable.json || exit "$?"
cat bin/generated-immutable.json
save_candidates testdata/inventories/unicode-boundary.json bin/generated-unicode.json || exit "$?"
if ./bin/ghostid check --policy testdata/policies/org-wildcard-stringlike.json --contract "$contract" --identities bin/generated-unicode.json --role "$role"; then code=0; else code=$?; fi
printf 'mixed check exit: %s\n' "$code" # 2
if ./bin/ghostid generate --inventory testdata/inventories/invalid-later-context.json; then code=0; else code=$?; fi
printf 'invalid generation exit: %s\n' "$code" # 3; no analysis follows
```

## Scope

Inventory membership does not establish workflow reachability, authentic token
issuance, attacker control, AWS role assumption or resource access. Candidates
remain a finite search set: a clean check is not a proof that every admitted
identity is approved. The role binding limitation in [contracts.md](contracts.md)
also remains unchanged.


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
