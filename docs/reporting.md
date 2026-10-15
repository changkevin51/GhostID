# Readable counterexample reports (Block 7)

The [CI collector](ci.md) preserves genuine JSON/text reports as artifacts and
publishes a bounded metadata summary. It never prints raw child diagnostics or
implements another evidence interpreter.

Block 9's [diff reports](diff.md) add a regression summary and transition rows,
then reuse this complete renderer separately for before and after policy
evidence. Their policy pointer spaces stay distinct. Existing check text and
JSON bytes are unchanged.

```text
ghostid check --policy <path> --contract <path> --identities <path> --role <role-arn> [--format json|text]
```

JSON remains the default. Explicit `--format json` produces the same bytes and
schema as omitting the flag. Exact `text` selects the report below; empty,
unknown, and differently cased values are usage errors (exit 3, empty stdout).
This is the raw `check` layout. Help keeps exit 0 and usage on stderr.
[Check-plan](terraform-plans.md) also accepts format selection, wrapping this
unchanged nested report with an overall adapter/provenance header.

Text rendering uses the existing checker result and already parsed policy. It
does not re-evaluate conditions, infer meaning from English diagnostics, or read
the contract again. The full candidate tuple is the concrete static witness.
An unapproved tuple is a violation only when supported trust evidence admits it.

## Layout and references

Every report includes the existing status, `supplied_candidates` scope, declared
role, exact CLI source labels, and all five counts including zeros. Every supplied
candidate gets its own row in numeric source order, including duplicates.

Pointers identify separate inputs:

- `candidate` references the `--identities` file.
- `contract` references `--contract`, including `/approvedIdentities`.
- `policy` references `--policy`: statements, checks, alternatives, and issues.

Generated candidate pointers refer to the saved generated array. Inventory
provenance is not carried by Block 6 and is not invented here. The declared
role is a user-supplied label bound to the contract; it does not authenticate
policy ownership in AWS. Paths are displayed exactly as passed, without resolving
or normalizing them.

All input-derived strings use ASCII Go quoted string literals, not JSON string
syntax. Quotes and backslashes are escaped; newline is `\n`, tab `\t`, ESC
`\x1b`, `é` is `\u00e9`, and invisible or directional Unicode is escaped too.
`strconv.Unquote` recovers the original string. No shortening, trimming, Unicode
normalization, percent decoding, or case conversion occurs. `%3A` remains literal.
The report itself uses ASCII and LF line endings, with a final newline and no
colors, timestamps, automatic wrapping, or pagers.

Ordinary approved-access and no-Allow-match rows are compact. Violations,
explicit denial, and indeterminate rows receive additional recorded evidence.
Detailed unsuccessful checks remain available in JSON. `no_allow_match` means
no supported Allow matched; it does not claim an explicit Deny.

## Complete example

Using the six-context inventory saved as `bin/generated-six.json`, the
organization wildcard policy, production-only contract, and declared role below
produces this text with exit 1:

```text
GhostID check
status: violations_found
scope: supplied_candidates
roleArn (declared): "arn:aws:iam::123456789012:role/production-deploy"
policy: "testdata/policies/org-wildcard-stringlike.json"
contract: "testdata/contracts/prod-main.json"
identities: "bin/generated-six.json"
counts: checked=6 approved_access=1 violations=1 not_admitted=4 indeterminate=0
summary: Concrete static counterexamples to the supplied approval contract: 1.
limits: Static, finite-candidate analysis; no proof of token issuance, workflow reachability, attacker control, AWS role assumption or resource access.
role note: The declared role is a user-supplied label; policy ownership in AWS is unverified.
references: candidate=identities; contract=contract; policy=policy.
strings: ASCII Go-quoted literals; escapes preserve original strings.

candidate "/0": status=approved_access approved=true decision=matches_trust resolution=allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/main"

candidate "/1": status=not_admitted approved=false decision=does_not_match_trust resolution=no_allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo"

candidate "/2": status=not_admitted approved=false decision=does_not_match_trust resolution=no_allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/production-deploy:ref:refs/tags/v1"

candidate "/3": status=not_admitted approved=false decision=does_not_match_trust resolution=no_allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/production-deploy:environment:production"

candidate "/4": status=not_admitted approved=false decision=does_not_match_trust resolution=no_allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/production-deploy:pull_request"

candidate "/5": status=violation approved=false decision=matches_trust resolution=allow_match
  providerArn: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  aud: "sts.amazonaws.com"
  sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"
  finding: Concrete static counterexample to the supplied approval contract.
  roleArn (declared): "arn:aws:iam::123456789012:role/production-deploy"
  contract "/approvedIdentities": No exact approved providerArn AND aud AND sub tuple matched.
  allowed_by: policy "/Statement/0"
  policy "/Statement/0": effect=Allow match=true; provider and all clauses (AND)
    providerArn: policy "/Statement/0/Principal/Federated" value="arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" match=true
    aud StringEquals: policy "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud" value="sts.amazonaws.com" match=true
    sub StringLike: policy "/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub" value="repo:ghostid-lab/*:ref:refs/heads/main" match=true
  deny precedence: allow_match confirms no matching Deny overrides admission.
```

The violation records that no exact approved **providerArn AND aud AND sub**
tuple matched. Matching Allow groups stay separate, and each shows its provider
and all condition clauses (AND). Literal values are joined by their exact source
pointers, while booleans come from the recorded evaluation. A broad-looking
pattern alone does not establish a violation. Subjects remain opaque strings;
the report does not label a repository, branch, or person unauthorized.

Condition arrays, including singletons, show OR alternatives with every failed,
matching, and duplicate item in source order. For a release admitted by the later
alternative in `prod-main-release.json`:

```text
    sub StringEquals: policy "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub" match=true; alternatives (OR)
      policy "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/0" value="repo:ghostid-lab/production-deploy:ref:refs/heads/main" match=false
      policy "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/1" value="repo:ghostid-lab/production-deploy:ref:refs/heads/release" match=true
```

## Denial, incomplete analysis, and exits

After adding the experimental Deny, `/5` becomes `not_admitted`, retaining
`does_not_match_trust / explicit_deny`. It has no violation block. Its additional
evidence begins:

```text
  denied_by: policy "/Statement/1"
  overridden_allows: policy "/Statement/0" (effect=Allow match=true)
  policy "/Statement/1": effect=Deny match=true; provider and all clauses (AND)
```

Every matching Deny gets its own complete provider/condition evidence, even when
duplicated at another source position. Applicable Allows remain true and are
identified as overridden. A Deny-only result says `overridden_allows: none recorded.`
An approved identity denied by the policy is also `not_admitted`, not a violation.

For an indeterminate row, resolution and matching evidence are absent. Every
unsupported pointer and reason is displayed, even when other checks might fail:

```text
  analysis: Incomplete; no trust admission or nonadmission decision was made.
  unsupported: policy "/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub" reason="StringLike wildcard matching requires an ASCII supplied sub value"
```

An approved identity can remain indeterminate. Policy support issues retain
precedence over context issues. Overall incomplete analysis never suppresses
known violations: the Unicode inventory has `/0` approved access, `/1` incomplete
Unicode context, and `/2` a definite experimental violation. Its summary is:

```text
status: indeterminate
counts: checked=3 approved_access=1 violations=1 not_admitted=0 indeterminate=1
summary: Analysis incomplete; definite violations found among supplied candidates: 1.
```

Clean reports say exactly `No violations found among supplied candidates.` No
report makes a PASS, SAFE, global safety, authenticity, reachability, or verified
AWS-access claim. See [supported semantics](supported-semantics.md),
[contracts](contracts.md), and [inventories](inventories.md) for the unchanged model.

| Exit | Meaning in either check format |
|---|---|
| 0 | All rows supported; no violations among supplied candidates |
| 1 | All rows supported; definite violations found |
| 2 | At least one indeterminate row; known violations retained |
| 3 | Usage, input, execution, or reporting failure |

Analysis output goes only to stdout; exits 0, 1, and 2 have empty stderr.
Complete input validation and rendering precede writing, so malformed later
inputs and unresolved required evidence produce no partial report. Output-device
failure returns exit 3 but may have already accepted a prefix. There is no new
JSON schema, report ingestion, output-file flag, or automatic generate/check flow.

## Credential-free demonstrations

These use one saved six-context array and the production-main contract:

| Policy | Checked | Approved access | Violations | Not admitted | Indeterminate | Exit |
|---|---|---|---|---|---|---|
| `prod-main.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `org-wildcard-stringlike.json` | 6 | 1 | 1 | 4 | 0 | 1 |
| `org-main-except-experimental.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `stringnotlike.json` | 6 | 0 | 0 | 0 | 6 | 2 |
| Organization wildcard + Unicode array | 3 | 1 | 1 | 0 | 1 | 2 |

### Windows PowerShell

Run from the repository root. Explicit UTF-8 decoding and saving avoids Windows
PowerShell's UTF-16 redirection default. Save candidates only after generation
succeeds; failure throws so an old file cannot silently become the next input.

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
            $CandidatePath,
            ($jsonLines -join "`n") + "`n",
            [Text.UTF8Encoding]::new($false)
        )
    } finally {
        [Console]::OutputEncoding = $encodingBefore
    }
}

$role = 'arn:aws:iam::123456789012:role/production-deploy'
$contract = 'testdata/contracts/prod-main.json'
$candidates = 'bin/generated-six.json'

Save-GhostCandidates 'testdata/inventories/six-contexts.json' `
    (Join-Path (Get-Location) $candidates)

$cases = @(
    @{ Policy = 'prod-main'; Exit = 0 },
    @{ Policy = 'org-wildcard-stringlike'; Exit = 1 },
    @{ Policy = 'org-main-except-experimental'; Exit = 0 },
    @{ Policy = 'stringnotlike'; Exit = 2 }
)

foreach ($case in $cases) {
    foreach ($format in @('json', 'text')) {
        .\bin\ghostid.exe check `
            --policy "testdata/policies/$($case.Policy).json" `
            --contract $contract --identities $candidates `
            --role $role --format $format
        $checkExit = $LASTEXITCODE
        if ($checkExit -ne $case.Exit) { throw "Unexpected exit $checkExit" }
        "format=$format exit=$checkExit"
    }
}

$unicodeCandidates = 'bin/generated-unicode.json'
Save-GhostCandidates 'testdata/inventories/unicode-boundary.json' `
    (Join-Path (Get-Location) $unicodeCandidates)

foreach ($format in @('json', 'text')) {
    .\bin\ghostid.exe check `
        --policy testdata/policies/org-wildcard-stringlike.json `
        --contract $contract --identities $unicodeCandidates `
        --role $role --format $format
    $checkExit = $LASTEXITCODE
    if ($checkExit -ne 2) { throw "Unexpected mixed-result exit $checkExit" }
    "format=$format exit=$checkExit"
}
```

### macOS / Linux

Native output is UTF-8. Conditional verdict calls retain expected exits 1 and 2
even under `set -e`:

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
candidates=bin/generated-six.json

save_candidates testdata/inventories/six-contexts.json "$candidates" || exit "$?"

for policy in prod-main org-wildcard-stringlike org-main-except-experimental stringnotlike; do
  case "$policy" in
    prod-main|org-main-except-experimental) expected=0 ;;
    org-wildcard-stringlike) expected=1 ;;
    stringnotlike) expected=2 ;;
  esac
  for format in json text; do
    if ./bin/ghostid check \
      --policy "testdata/policies/$policy.json" \
      --contract "$contract" --identities "$candidates" \
      --role "$role" --format "$format"; then
      code=0
    else
      code=$?
    fi
    [ "$code" -eq "$expected" ] || exit 3
    printf 'format=%s exit=%s\n' "$format" "$code"
  done
done

save_candidates testdata/inventories/unicode-boundary.json \
  bin/generated-unicode.json || exit "$?"

for format in json text; do
  if ./bin/ghostid check \
    --policy testdata/policies/org-wildcard-stringlike.json \
    --contract "$contract" --identities bin/generated-unicode.json \
    --role "$role" --format "$format"; then
    code=0
  else
    code=$?
  fi
  [ "$code" -eq 2 ] || exit 3
  printf 'format=%s exit=%s\n' "$format" "$code"
done
```


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
