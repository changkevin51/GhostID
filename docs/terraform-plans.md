# Selected Terraform plan roles (Block 8)

Block 10's [CI gate](ci.md) compares raw policy blobs independently of this
adapter. It does not run Terraform or provision AWS resources.

Block 9 adds [diff](diff.md) for two explicitly supplied raw trust policies.
It is independent of this adapter and adds no diff-plan or Terraform lifecycle
comparison. This command's extraction, envelope, binding, and exits stay unchanged.

```text
ghostid check-plan --plan <path> --resource <exact-address> --contract <path> --identities <path> --role <role-arn> [--format json|text]
```

This command checks one selected proposed role and a finite supplied candidate
set. GhostID reads an existing saved-plan JSON export; it never executes
Terraform, a provider, a shell, or cloud requests. Contracts, candidates, IAM
semantics, Unicode boundaries, and raw-command output remain unchanged.

JSON is the default; explicit `json` gives identical bytes. Only exact `json`
and `text` are accepted. Help returns 0 with usage on stderr and no stdout.
Arguments are required and positional extras are rejected.

## External format and local subset

[HashiCorp's JSON format](https://developer.hashicorp.com/terraform/internals/json-format)
defines compatibility through `format_version`, current/deposed instance changes,
and after-value metadata. The adapter consumes these fields, not configuration
expressions. The [AWS role resource documentation](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role)
identifies `assume_role_policy` and `arn`; its [maintained source](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/r/iam_role.html.markdown)
is also available without the registry UI.

Local rules:

- The root is an object with a required `format_version` string and, for major 1,
  a `resource_changes` array. A state-only export without that array is an error.
- Version syntax is canonical nonnegative decimal `major.minor`, without leading
  zeros except `0`. There is no numeric conversion or machine-integer limit.
  Major `1` accepts compatible minor additions. A well-formed other major is
  indeterminate and its resource schema is not interpreted. Missing/malformed
  versions are errors. The optional Boolean `errored` flag is validated before
  compatibility handling. `terraform_version` is unconsumed descriptive data.
- Ignore unconsumed extra fields, including `planned_values`, `prior_state`,
  `configuration`, `previous_address`, `complete`, and `applyable`. No expressions,
  graphs, state collectors, automatic generation, or whole-plan analysis apply.
- Every resource-change entry must be an object with a nonempty string `address`.
  If `deposed` is present, it must be a nonempty string. Scan the entire array
  before accepting the target, including later identifiers. Other entries' mode,
  type, provider, and value bodies are not inspected semantically.
- Addresses are opaque, exact, case-sensitive strings, including module paths,
  count indices, and quoted for_each keys. No trimming, parsing, or shortening.
  Select only the current record (no `deposed` key). Current and distinct valid
  deposed records can share the target address. Duplicate target address/deposed
  identifiers are errors, including a later duplicate current record.
- The selected current record requires `mode: "managed"`, `type: "aws_iam_role"`,
  and a nonempty string `provider_name`. Missing/wrong/data targets are selection
  errors. Only `registry.terraform.io/hashicorp/aws` is supported; another provider
  is indeterminate and its value schema is not interpreted.
- The selected change must be an object. Actions must be a nonempty array of
  nonempty strings. Support exactly `["no-op"]`, `["create"]`, `["update"]`,
  `["delete","create"]`, and `["create","delete"]`. Delete-only is an error:
  there is no surviving proposed role. Other well-formed sequences are
  indeterminate. Known consumed attributes are still validated for these
  unsupported sequences, but no candidate evaluation is produced.

Both JSON layers use the existing strict decoder: duplicate keys after
unescaping, trailing data, U+FFFD/invalid UTF-8/unpaired surrogate escapes, and
depth beyond 64 are errors; one leading UTF-8 BOM is accepted independently in
each layer. Strict outer decoding applies even to otherwise unconsumed data.
Embedded policy parsing applies only when the policy is known and nonsensitive.

## Availability and role binding

The only policy source is `change.after.assume_role_policy`. `after` may be absent
or null, representing unavailable proposed values; a present non-null value must
be an object. Never fall back to `before`, names, principal accounts, prior state,
configuration expressions, or a conflicting planned-values copy. Never decode
URLs/base64 or interpolate placeholders.

| Proposed policy | Classification |
|---|---|
| Known nonempty string | Parse its decoded JSON using the existing policy parser |
| Supported metadata marks unknown | Adapter indeterminate, even with a placeholder or known before policy |
| Missing/null | Adapter indeterminate |
| Known wrong type, empty string, malformed embedded JSON | Input error |
| Valid JSON outside the IAM subset | Existing checker indeterminate rows, not an adapter issue |
| Consumed policy or ARN marked sensitive | Unsupported ingestion, no candidate evaluation |

Absent `after_unknown`/`after_sensitive` objects mean no markers. Present objects
can contain absent/false/true Boolean markers for `arn` and `assume_role_policy`.
Unrelated attribute metadata does not block a known policy. Present null, string,
number, or array roots are malformed; null/string/number consumed markers are
malformed too. Whole-object Boolean roots or nested object/array markers for
these scalar attributes are explicitly unsupported metadata: indeterminate,
never an implicit all-known interpretation.

Sensitivity precedes unknown handling for a policy; unsupported marker shapes
also prevent interpretation. Sensitive consumed contents are not semantically
parsed, bound, or displayed. The required strict outer JSON decode still occurs.
This is a local ingestion boundary, not a general redaction service for plans.

`--role` must pass the existing basic IAM ARN validation and exactly equal the
contract's role. A known nonsensitive after ARN must pass the same validation
and match that declaration; mismatch is an error. Role paths are supported.

- `planned_arn_matched`: the known after ARN equals the declared contract role.
- `declared_role_only`: after ARN is unknown, missing, or null. A known policy
  may still be checked, but final ARN/account is not established. A placeholder
  covered by an unknown marker is ignored, and before ARN is never reused.
- Binding metadata is omitted when provider/version extraction or consumed ARN
  metadata is unsupported/sensitive. No successful planned binding is invented.

Both modes describe artifact consistency, not verified deployed AWS ownership.
Plan name/account/provider settings cannot manufacture a final ARN.

If root `errored` is present, it must be Boolean. True adds `plan_errored` and
forces overall indeterminate. A usable selected policy still produces its full
checker findings, including definite violations. Terraform's complete/applyable
flags do not decide GhostID security status or whole-plan deployment readiness.

The CLI parses the plan, the full contract, declared-role binding, and every
candidate before producing an indeterminate report. It then validates any known
planned ARN and evaluates usable policy data. An unknown policy cannot hide a
malformed later contract/candidate entry. Input errors produce no analysis.

## Version 1 output envelope

All fields below appear in the listed order. There is no change to `check.Result`.

| Field | Type / presence |
|---|---|
| `version` | Integer `1`, always |
| `status` | `no_violations_found`, `violations_found`, or `indeterminate`, always |
| `scope` | String `selected_resource`, always |
| `roleArn` | Declared contract role string, always |
| `source` | Object below, always |
| `issues` | Ordered array of adapter issues, always; `[]` when none |
| `check` | Complete unchanged checker object when evaluated; otherwise literal `null`, never omitted |

`source` contains, in order:

| Field | Meaning / presence |
|---|---|
| `kind` | `terraform_plan`, always |
| `plan_path` | Exact CLI path label, always |
| `format_version` | Original validated string, always |
| `resource_address` | Exact requested CLI address, always; selection is confirmed only by `resource_pointer` |
| `resource_pointer` | Selected current entry's outer pointer; omitted if selection could not be interpreted |
| `policy_pointer` | Actual outer after attribute location, only when that attribute was encountered; omitted for absent attributes/unavailable schema extraction |
| `role_binding` | One of the two binding strings above; omitted when binding metadata is unavailable |

A policy pointer may identify an existing unknown placeholder or null value; it
does not imply usable policy data. It is never fabricated for an absent value.
Issue pointers may name a required missing field, following existing input-error
conventions. Format-incompatible reports contain no resource/policy pointers or
successful binding label.

Each adapter issue contains `code`, `pointer`, and `reason` strings. Codes are:

| Code | Source pointer / meaning |
|---|---|
| `unsupported_format_version` | `/format_version`; unsupported major |
| `unsupported_provider` | Selected `/provider_name`; foreign provider |
| `unsupported_actions` | Selected `/change/actions`; unsupported sequence |
| `unsupported_metadata` | The consumed metadata root/marker; unsupported shape |
| `policy_unknown` | Selected `/change/after_unknown/assume_role_policy` |
| `policy_unavailable` | Expected selected `/change/after/assume_role_policy` location |
| `sensitive_policy` | Selected `/change/after_sensitive/assume_role_policy` |
| `sensitive_role_arn` | Selected `/change/after_sensitive/arn` |
| `plan_errored` | `/errored`; usable checker findings retained |

Sort issues lexicographically by pointer, then code, then reason. Preserve nested
candidate/statement/alternative source order and all duplicates as before.
Reasons do not drive classification. Any extraction-blocking issue sets check
to null; only `plan_errored` permits otherwise usable candidate evaluation.

An unknown-policy example is:

```json
{
  "version": 1,
  "status": "indeterminate",
  "scope": "selected_resource",
  "roleArn": "arn:aws:iam::123456789012:role/production-deploy",
  "source": {
    "kind": "terraform_plan",
    "plan_path": "testdata/plans/unknown-policy.json",
    "format_version": "1.2",
    "resource_address": "aws_iam_role.deploy",
    "resource_pointer": "/resource_changes/0",
    "policy_pointer": "/resource_changes/0/change/after/assume_role_policy",
    "role_binding": "planned_arn_matched"
  },
  "issues": [
    {
      "code": "policy_unknown",
      "pointer": "/resource_changes/0/change/after_unknown/assume_role_policy",
      "reason": "proposed trust policy is unknown"
    }
  ],
  "check": null
}
```

With known broad policy, check contains all six rows and counts
`checked=6, approved_access=1, violations=1, not_admitted=4, indeterminate=0`.
Candidate `/5` retains Allow `/Statement/0` and contract `/approvedIdentities`.
An errored version of that plan retains the same nested violation with overall
status indeterminate. No checked counts or candidate decisions are fabricated
when check is null.

| Exit | Meaning |
|---|---|
| 0 | Complete selected-resource analysis; no violations among candidates; also help |
| 1 | Complete selected-resource analysis; definite violation |
| 2 | Any adapter issue or nested checker indeterminate; known findings retained |
| 3 | Usage, malformed input, selection/binding, execution/reporting error; no analysis report |

JSON and text have the same exits and empty stderr on completed analysis.
Rendering and encoding finish before writing. An output-device failure returns
3 but may have accepted a prefix. No whole-plan safety or successful deployment
claim follows from exit 0.

## Text and pointer spaces

Text adds an ASCII-escaped header, adapter issues, and the unchanged Block 7
renderer as an indented nested report. For an errored broad plan it begins:

```text
GhostID check-plan
status: indeterminate
scope: selected_resource
roleArn (declared): "arn:aws:iam::123456789012:role/production-deploy"
plan: "testdata/plans/errored-broad.json"
format_version: "1.2"
resource (requested): "aws_iam_role.deploy"
resource_pointer (outer plan): "/resource_changes/0"
policy_pointer (outer plan attribute): "/resource_changes/0/change/after/assume_role_policy"
role_binding: planned_arn_matched (planned ARN equals the declared contract role; deployed ownership unverified)
summary: Selected-resource analysis incomplete; definite violations retained: 1.
```

An adapter issue and explicit pointer-space explanation precede the indented
candidate evaluation. The final line repeats `overall check-plan status:
indeterminate`. An inner clean report cannot replace that outer status.
Unavailable policies instead say `candidate evaluation: unavailable (check=null)`
and show no candidate counts, matching checks, or admission decision.

- Adapter pointers reference the outer plan JSON.
- `/Statement/0`, condition, alternative, denial and unsupported policy pointers
  reference the **decoded JSON string** at the outer policy attribute.
- Candidate pointers reference the supplied identities file, including a saved
  generated array. Contract pointers reference its separate contract file.

An inner pointer is not concatenated after the outer string pointer: such a path
would not be traversable in the original plan. File labels, addresses, pointers,
issue reasons, and literal evidence use the existing lossless ASCII Go quoting.
No re-evaluation or subject interpretation occurs in either renderer.

## Export an existing saved plan (optional user step)

[Terraform show](https://developer.hashicorp.com/terraform/cli/commands/show)
accepts an existing saved plan and `-json`; omitting the file instead describes
state. The [plan tutorial](https://developer.hashicorp.com/terraform/tutorials/cli/plan)
also documents exporting saved plans. Exports can contain sensitive data; keep
real exports out of version control. These steps are performed by the user with
an existing Terraform setup, not by the public GhostID CLI or the adapter demos
below. Block 11's separate [developer lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) can
prepare genuine fresh-state saved plans without an account.

Windows PowerShell, using an existing saved plan:

```powershell
$encodingBefore = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $jsonLines = & terraform show -json 'existing.tfplan'
    $exportExit = $LASTEXITCODE
    if ($exportExit -ne 0) { throw "Export failed: exit $exportExit" }
    [IO.File]::WriteAllText(
        (Join-Path (Get-Location) 'exported-plan.json'),
        ($jsonLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false)
    )
} finally { [Console]::OutputEncoding = $encodingBefore }
```

macOS/Linux:

```sh
if exported=$(terraform show -json existing.tfplan); then
  printf '%s\n' "$exported" > exported-plan.json || exit "$?"
else
  code=$?
  printf 'Export failed: exit %s\n' "$code" >&2
  exit "$code"
fi
```

There are no apply/destroy or new-plan steps. Saving occurs only after export
success, avoiding empty/stale input being used as a successful export.

## Credential-free synthetic demonstrations

All fixtures under [testdata/plans](https://github.com/changkevin51/GhostID/blob/main/testdata/plans/README.md) are labeled
synthetic examples, not real exports. Reuse one six-context generated array,
one production-main contract, one declared role, and one requested address:

| Plan fixture | Checked | Approved access | Violations | Not admitted | Indeterminate | Exit |
|---|---|---|---|---|---|---|
| `narrow.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `broad.json` | 6 | 1 | 1 | 4 | 0 | 1 |
| `deny-corrected.json` | 6 | 1 | 0 | 5 | 0 | 0 |
| `unknown-policy.json` | unavailable; check=null | — | — | — | — | 2 |
| `unsupported-policy.json` | 6 | 0 | 0 | 0 | 6 | 2 |
| `create-unknown-arn.json` | 6 | 1 | 1 | 4 | 0 | 1 |
| `errored-broad.json` | 6 | 1 | 1 | 4 | 0 | 2 |
| `malformed-policy.json`, `arn-mismatch.json` | no report | — | — | — | — | 3 |

The create case shows `declared_role_only`. The corrected experimental `/5`
shows Deny `/Statement/1`, with its applicable Allow retained. The errored case
retains the broad `/5` violation while overall status is incomplete.

### Windows PowerShell

Run from the repository root; this demo never requires Terraform or credentials.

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

$candidates = 'bin/generated-six.json'
Save-GhostCandidates 'testdata/inventories/six-contexts.json' `
    (Join-Path (Get-Location) $candidates)
$contract = 'testdata/contracts/prod-main.json'
$role = 'arn:aws:iam::123456789012:role/production-deploy'
$resource = 'aws_iam_role.deploy'
$cases = @(
    @{ Plan = 'narrow'; Exit = 0 },
    @{ Plan = 'broad'; Exit = 1 },
    @{ Plan = 'deny-corrected'; Exit = 0 },
    @{ Plan = 'unknown-policy'; Exit = 2 },
    @{ Plan = 'unsupported-policy'; Exit = 2 },
    @{ Plan = 'create-unknown-arn'; Exit = 1 },
    @{ Plan = 'errored-broad'; Exit = 2 },
    @{ Plan = 'malformed-policy'; Exit = 3 },
    @{ Plan = 'arn-mismatch'; Exit = 3 }
)
foreach ($case in $cases) {
    foreach ($format in @('json', 'text')) {
        .\bin\ghostid.exe check-plan --plan "testdata/plans/$($case.Plan).json" `
            --resource $resource --contract $contract --identities $candidates `
            --role $role --format $format
        $checkExit = $LASTEXITCODE
        if ($checkExit -ne $case.Exit) { throw "Unexpected exit $checkExit" }
        "plan=$($case.Plan) format=$format exit=$checkExit"
    }
}
```

### macOS / Linux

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
save_candidates testdata/inventories/six-contexts.json "$candidates" || exit "$?"
contract=testdata/contracts/prod-main.json
role=arn:aws:iam::123456789012:role/production-deploy
resource=aws_iam_role.deploy

for plan in narrow broad deny-corrected unknown-policy unsupported-policy create-unknown-arn errored-broad malformed-policy arn-mismatch; do
  case "$plan" in
    narrow|deny-corrected) expected=0 ;;
    broad|create-unknown-arn) expected=1 ;;
    unknown-policy|unsupported-policy|errored-broad) expected=2 ;;
    malformed-policy|arn-mismatch) expected=3 ;;
  esac
  for format in json text; do
    if ./bin/ghostid check-plan --plan "testdata/plans/$plan.json" \
      --resource "$resource" --contract "$contract" --identities "$candidates" \
      --role "$role" --format "$format"; then code=0; else code=$?; fi
    [ "$code" -eq "$expected" ] || exit 3
    printf 'plan=%s format=%s exit=%s\n' "$plan" "$format" "$code"
  done
done
```

Only the selected proposed policy and supplied tuples are analyzed. Results do
not establish authentic token issuance, workflow reachability, attacker control,
AWS role assumption, resource access, or whether the whole plan can deploy.


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
