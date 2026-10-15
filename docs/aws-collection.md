# Read-only AWS collection (Block 13)

The optional [GitHub collector](github-collection.md) independently exports
selected-repository inventories. Review both manifests and verify selected
artifact hashes before offline consumption; neither collector creates approval
or proves that a workflow can issue a token or assume the selected role.

`ghostid-aws` is a separate optional collector. It exports deployed role trust
policies for ordinary offline [check](contracts.md) and [diff](diff.md).
Collection never evaluates admission or approval, generates intent/candidates,
requests GitHub tokens, probes STS role assumption, or changes IAM resources.
Core GhostID commands, schemas and exits remain unchanged and offline.

Implementation is **implementation_ready** following account-free verification.
No live AWS collection has been run. **live_collection_verified** additionally
requires a separately authorized bounded read and recorded scope, permissions,
artifacts and offline consumption. The controlled six-case OIDC protocol in
[Block 12](live-verification.md) has its own independent evidence requirements.

## Installation and explicit scope

Build using Go 1.23 or later:

```sh
go build -o bin/ghostid ./cmd/ghostid
go build -o bin/ghostid-aws ./cmd/ghostid-aws
# Windows: use bin/ghostid.exe and bin/ghostid-aws.exe.
```

Install a trusted official AWS CLI **2.37.12** separately. See the
[AWS installation and integrity instructions](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
and [Block 12's pinned-tool preparation](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/README.md).
The collector verifies the version and records the executable's SHA-256; this
does not authenticate the whole installation, local configuration or a signature.
No tool installation or login occurs automatically.

```text
ghostid-aws collect --profile PROFILE --account-id ACCOUNT --region REGION
  --role ARN [--role ARN ...] --out FRESH_DIRECTORY [--aws BINARY]

ghostid-aws collect --profile PROFILE --account-id ACCOUNT --region REGION
  --path-prefix PREFIX --out FRESH_DIRECTORY [--aws BINARY]
```

`--aws` defaults to `aws`. All other displayed inputs are required. Selection
modes are mutually exclusive. Exact role mode needs no ListRoles permission.
Duplicate ARNs and conflicting role-name lookups fail before collection.
No wildcards are expanded in supplied ARNs or prefixes.

A prefix begins `/`, is at most 512 printable ASCII characters and is compared
literally, case-sensitively to returned role paths. Prefer `/team/` over `/team`
when a path boundary is intended. Explicit `/` selects the account's roles,
subject to finite limits; it is never an implicit default.

One commercial `aws` account is allowed per run. Foreign accounts/partitions,
unknown regions, unknown/repeated singleton flags, empty values and positional
extras fail. Regions come from the pinned CLI's 34-entry commercial partition
table. IAM is global; region configures STS/tool behavior, not a separate role
inventory. See [IAM endpoints](https://docs.aws.amazon.com/general/latest/gr/iam-service.html).

Output must be a fresh local directory beneath an existing trusted private
parent. Existing paths, symlink/reparse ancestors, device/UNC paths and reserved
Windows names are rejected. Spaces are supported. Use ignored `bin/` locally;
trust documents and account identities can contain internal information.

## Authentication and minimal permissions

Use an existing explicit named profile, including authenticated SSO or a
short-lived profile. The selected AWS executable and local profile configuration,
including credential_process, are trusted operator inputs. The collector does
not implement login or credential-provider/assumption chains. The CLI can refresh
or exchange credentials internally; an expired SSO login requires separate
operator renewal. See [SSO profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html).

Every direct service invocation includes the same profile and region, signed
requests, JSON output/errors, TLS verification, no pager/prompt/debug, and bounded
connect/read timeouts. It permits only:

- STS GetCallerIdentity before IAM and after collection.
- IAM ListRoles in prefix mode.
- IAM GetRole for selected/accepted discovered roles.
- IAM GetOpenIDConnectProvider for exact referenced canonical GitHub providers.

IAM uses `https://iam.amazonaws.com`; STS uses the validated regional endpoint.
Explicit endpoint arguments and `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`
prevent configured endpoint substitution. No endpoint override flag is exposed.
See [endpoint precedence](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-endpoints.html).

The child environment preserves home, explicit configuration/credentials-file
locations, working directory and profile/cache behavior. It removes ambient AWS
credentials/profile selectors, web identity, container/metadata sources, endpoint
and model overrides, proxy/ambient CA overrides, and Python overrides. Metadata,
pager and prompts are disabled. Profile-local trust configuration remains an
operator responsibility; profiles requiring removed ambient sources fail.

UTF-8 is forced using `PYTHONIOENCODING=utf-8` and `PYTHONUTF8=1`, including Windows
pipe output. CLI history, if enabled by the profile, is redirected with
`AWS_CLI_HISTORY_FILE` to separate private scratch and removed before publication.
Profile credential caches are not copied or removed. See
[CLI environment settings](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html).

GetCallerIdentity must bind the initial caller to the declared account/partition
before IAM begins. The closing caller is checked again; same-account session
renewal is allowed. These are CLI-reported observations, not signed exports.

For one selected lab role, this is a minimal **unapplied** IAM read example.
Replace the synthetic account/ARNs with explicitly authorized targets:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "iam:GetRole",
      "Resource": "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust"
    },
    {
      "Effect": "Allow",
      "Action": "iam:GetOpenIDConnectProvider",
      "Resource": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  ]
}
```

Prefix discovery additionally needs:

```json
{"Effect":"Allow","Action":"iam:ListRoles","Resource":"*"}
```

Restrict GetRole to the reviewed path ARN pattern, for example
`arn:aws:iam::123456789012:role/ghostid-lab/*`. GetRole/provider reads support
resource restrictions; ListRoles does not. The prefix filter is not an IAM
authorization restriction and may expose listing metadata beyond the set of
GetRole permissions. GetCallerIdentity requires valid authentication but no
additional Allow. Profile authentication can require separate permissions.
No AdministratorAccess, PassRole, IAM writes or permission-policy reads are used.
See [IAM authorization](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html)
and [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

## Pagination, limits and policy preservation

Prefix mode uses CLI windows with `--max-items 25 --page-size 25`, passing only
CLI NextToken to `--starting-token`. It never decodes tokens or falls back to
service Marker/IsTruncated. Empty/short windows with continuation are not
exhaustion. Repeated tokens, invalid fields and duplicate/conflicting identities
fail. Each whole window is validated before its rows are accepted.
See [CLI pagination](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-pagination.html).

Known roles are sorted by full ARN before reading. A failed later window does
not discard accepted earlier windows. Each role still needs GetRole; its listed
policy is never substituted. RoleName is the ARN's last component, while full
ARN/name/path/account must match. Listing/GetRole RoleId drift withholds that
role's policy and records both identities.

| Fixed bound | Value |
|---|---:|
| Explicit/known roles | 1,000 |
| Enumeration windows | 100 |
| Window/page items | 25 |
| Child stdout / stderr | 4 MiB / 1 MiB |
| Emitted policy | 1 MiB |
| Aggregate response / bundle bytes | 64 MiB / 64 MiB |
| Child / overall duration | 45 seconds / 15 minutes |
| Closing-identity reserve | Last 45 seconds |
| Connect / socket read timeout | 10 / 20 seconds |
| Attempts per logical operation | 3 |
| Retry waits | 1 second, then 2 seconds |

Response storage reserves one stdout/stderr allowance for closing identity;
artifact storage reserves one stdout allowance for manifest overhead. Reaching
these work ceilings is incomplete, not successful first-N collection. The final
report can still fail if closing verification or publication cannot complete.
Explicit input above 1,000 targets is a usage error. Select a smaller scope rather
than tuning limits; no tuning flags are provided.

Only recognized transient throttling/service/connection/timeouts are retried.
AccessDenied, NoSuchEntity, expired authentication and malformed responses are
not retried as empty successes. Recovered errors remain attempt records.
CLI attempts/starts and logical windows are not HTTP-call counts: pagination,
profile authentication and the CLI itself can make multiple underlying calls.

Policy handling is independent of the evaluator. Strictly decode the whole
response and bind its role, then preserve the entire policy JSON object:

- Decoded object: serialize all fields without filtering.
- Plain JSON string: parse without percent decoding.
- Encoded JSON string: path-style RFC 3986 percent decoding exactly once, then
  strict parsing. `+` stays `+`; recursive decoding and malformed input fail.

A plain document that fails parsing never falls back to decoding. Duplicate
keys, trailing data, unsupported Unicode corruption and depth violations fail
through the shared decoder. JSON numbers retain their observed lexical tokens;
arrays/duplicates and literal `%3A`, `%25`, `+`, case, whitespace and Unicode
remain. Object key order/formatting can change. Exports are UTF-8 without BOM,
indented JSON and one LF. Hashes cover those exact emitted bytes.

Only a JSON object root is required; no IAM grammar or supported-subset filter
is applied. Mixed/non-GitHub/unknown semantics remain present. A complete export
can later produce GhostID indeterminate or input error.

AWS documents encoded [GetRole transport](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html).
The CLI usually yields objects. Account-free installed-CLI probes verified its
object/plain-string forms and UTF-8 behavior. A fabricated plain wire policy
containing percent literals was decoded by the CLI before collection; the bundle
therefore records observed CLI JSON, not original wire bytes or a signed snapshot.

Provider observation covers Statement object/arrays and Principal/NotPrincipal
Federated scalar/flat string arrays. Only the exact same-account
`arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com`
is followed, once per run. Foreign/noncanonical/variable literals remain policy
data and unfollowed pointers. Opaque shapes mark the scan limited. This is not
all-IdP coverage or a proof about hidden references.

Provider files preserve URL, client-ID and thumbprint values, duplicates and
order. URL comparison only removes an exact HTTPS prefix; policies are untouched.
Multiple/empty audiences and absence of sts.amazonaws.com do not infer approval
or fail a complete typed response. Missing fields are explicit nulls with partial
status; wrong types/issuer mismatch are errors. A provider failure never removes
a valid role policy. There are no certificate/JWKS fetches or token validation.
See [provider response fields](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetOpenIDConnectProvider.html).

## Bundle schema and exits

```text
collection.json
roles/<lowercase SHA-256 of exact full role ARN>/trust-policy.json
providers/<lowercase SHA-256 of exact provider ARN>.json
```

Manifest version 1 has these required fields, in order. Unavailable facts use
null; arrays are arrays. It is separate from all core GhostID schemas.

| Field | Meaning |
|---|---|
| version, status, exit_code | 1; complete/partial/error; effective 0/2/3 |
| analysis_performed | Always false |
| account | declared, observed_before and observed_after/null |
| region | Exact validated region |
| authentication | named_profile; safe before/after callers; final_verified |
| tools | Collector version/Go/VCS facts; AWS CLI version/executable SHA-256 |
| selection | roles or path_prefix; sorted role_arns; path_prefix/null |
| provider_scope | exact_referenced_same_account_canonical_github |
| started_at, finished_at | UTC RFC 3339 collection times |
| limits | All fixed operational bounds |
| enumeration | required, complete/null, known_roles, scope_total/null, may_have_unseen, windows_attempted/completed, stop_code/null |
| counts | Partitions below, or null after binding invalidation |
| roles | Full-ARN-sorted selected/accepted roles |
| providers | Deduplicated ARN-sorted provider records |
| operations | Ordered safe attempt observations |
| issues | Unresolved fixed-code issues, deterministically sorted |

Caller fields are account, arn, user_id, captured_at. No profile name, private
configuration/credential path, environment, credential data or raw diagnostics
is recorded. VCS facts may be null or modified; the collector is not a release
signing or clean-source attestation system.

Role entries contain arn, requested_arn/null, listed/observed identity/null,
status, policy/null and provider_scan. Identity fields are arn, name, path and
role_id. Role statuses are collected, failed, not_attempted. Artifacts contain
file, sha256, representation and captured_at. Policy representations are
decoded_object, plain_json_string and rfc3986_json_string.

Scans contain complete/limited/not_performed status, provider_arns,
unfollowed_pointers and opaque_pointers. Provider records contain arn,
referenced_by role_arn/policy_pointer pairs, complete/partial/failed/not_attempted
status and artifact/null. Provider artifacts use metadata_projection and include
version, arn, url/null, url_comparison/null, client_ids/null, thumbprints/null and
captured_at. An empty returned array is distinct from an absent field.

Operations contain stage, operation, entity_arn/null, window/null, attempt,
started_at, finished_at, started, native_exit/null, outcome, code/null,
service_code/null and request_id/null. Stages are preflight, auth_before,
enumeration, roles, providers, auth_after and publication; outcomes are success,
error or transient_error. Version verification is a local preflight operation.

Issues contain stage, operation, entity_arn/null, window/attempt/null, code,
severity (incomplete/error/binding), service_code/null and request_id/null.
Unknown service-code text and arbitrary Message/additional fields are discarded.
Request IDs are retained only when safely represented; the CLI often omits them.
No English-message parsing. See [structured errors](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-error-format.html).

Required count partitions:

```text
roles_known = roles_collected + roles_failed + roles_not_attempted
role_reads_attempted = roles_collected + roles_failed
providers_known = providers_complete + providers_partial
                + providers_failed + providers_not_attempted
provider_reads_attempted = providers_complete + providers_partial + providers_failed
```

Additional counters are cli_attempts, cli_starts and response_bytes. Retries do
not increase entity counts. A failed logical read can have no native result if
the process never starts or a budget prevents it.

Explicit selection has a known declared total and complete=null for enumeration.
An exhausted prefix has a known total, including zero. Failed/interrupted
enumeration has scope_total=null and may_have_unseen=true. Unseen identities are
not fabricated failed roles. Complete enumeration is not an atomic IAM snapshot.

| Condition | Exit / publication |
|---|---|
| All collection complete, closing account verified | 0; complete bundle |
| Read denial/missing entity, drift, limits, exhausted transient failures, limited scan/missing metadata | 2; partial bundle with valid files and explicit failures |
| Malformed protocol, process start, authentication or unavailable closing verification | 3; error bundle retaining prior validated files when binding remains established |
| Known account/partition/resource/selection binding mismatch | 3; manifest only, resource entries cleared and counts=null |
| Usage/unsafe output/missing or wrong tool preflight | 3; no bundle |
| Write/hash/private cleanup/publication failure | 3; no final bundle |

Error outranks partial, which outranks complete. Exit 1 is unused. Stdout is
empty. Success has empty stderr; incomplete/error runs use fixed safe diagnostic
codes. Help is exit 0 with stderr usage. Collection success is not a security
verdict, and a partial bundle can retain a definite static violation.

## Publication, cancellation and limitations

Use a trusted local filesystem and private parent. Each invocation reserves a
fresh name, uses separate sibling scratch/staging directories, atomic successful
file writes and a final directory rename. Files/hashes/counts are validated;
collection.json is written last. No snapshots, raw errors or executables are
published. Scratch/history is removed before promotion.

Directories/files use 0700/0600 on Unix. Windows inherits the parent ACL; those
modes are not a Windows privacy guarantee. No automatic CI upload is configured.

Existing output is untouched and rejected; never reuse it as a new run after
ignoring exit 3. Ordinary cancellation stops new calls and may retain verified
facts in an error bundle. Hard termination can leave hidden
`.ghostid-aws-staging-*`, `.ghostid-aws-private-*` and a sibling `.ghostid-lock`.
After confirming no collector is running, remove only those exact owned paths.
A missing/uncompleted run is not complete. The output parent is not assumed to
be safe against an adversarial local filesystem writer.

Reads have separate capture times. Listing, GetRole, provider and caller reads
do not describe an atomic account state, token issuance, repository settings,
attacker control, successful assumption or resource permissions. Raw check/diff
accept user-declared files/roles; they do not authenticate this manifest, validate
provider audiences, or incorporate collection completeness automatically.

## Collection to offline check/diff

Prepare an independent [Block 11 bundle](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) at
`bin/lab-immutable` with actual authorized settings. Authenticate an existing
read-only profile separately. Deploy narrow only through the separately reviewed
lab runbook. Keep exactly the same contract/candidate bytes for all comparisons.
All output directories below must be fresh. These are manual live instructions,
not a claim of executed AWS observations.

### Windows PowerShell 5.1 / 7

```powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Core build failed' }
go build -o bin/ghostid-aws.exe ./cmd/ghostid-aws
if ($LASTEXITCODE -ne 0) { throw 'Collector build failed' }
$lab = Join-Path (Get-Location) 'bin/lab-immutable'
$role = (Get-Content (Join-Path $lab 'manifest.json') -Raw -Encoding UTF8 |
    ConvertFrom-Json).role_arn
$account = $role.Split(':')[4]
$profile = 'ghostid-readonly'

function Read-CollectedPolicy([string]$Bundle, [string]$RoleArn) {
    $m = Get-Content (Join-Path $Bundle 'collection.json') -Raw -Encoding UTF8 |
        ConvertFrom-Json
    if ($m.status -ne 'complete') { throw 'Inspect incomplete collection.json' }
    $rows = @($m.roles | Where-Object { $_.arn -ceq $RoleArn })
    if ($rows.Count -ne 1 -or $rows[0].status -ne 'collected') {
        throw 'Expected collected role missing'
    }
    $p = $rows[0].policy
    if ($p.file -cnotmatch '^roles/[0-9a-f]{64}/trust-policy\.json$') {
        throw 'Unexpected artifact path'
    }
    $path = Join-Path $Bundle $p.file
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $p.sha256) { throw 'Policy hash mismatch' }
    return $path
}

function Collect-Lab([string]$Out) {
    .\bin\ghostid-aws.exe collect --aws aws --profile $profile `
        --account-id $account --region us-east-1 --role $role --out $Out
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Collection exit $code; inspect available manifest" }
    return Read-CollectedPolicy $Out $role
}

$before = Collect-Lab (Join-Path (Get-Location) 'bin/aws-narrow')
foreach ($format in @('json', 'text')) {
    .\bin\ghostid.exe check --policy $before --contract "$lab/contract.json" `
        --identities "$lab/candidates.json" --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Unexpected narrow exit $code" }
}

# Continue only after a separately authorized broad-trust change.
$after = Collect-Lab (Join-Path (Get-Location) 'bin/aws-broad')
foreach ($format in @('json', 'text')) {
    .\bin\ghostid.exe check --policy $after --contract "$lab/contract.json" `
        --identities "$lab/candidates.json" --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 1) { throw "Unexpected broad exit $code" }
    .\bin\ghostid.exe diff --before-policy $before --after-policy $after `
        --contract "$lab/contract.json" --identities "$lab/candidates.json" `
        --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 1) { throw "Unexpected new-violation exit $code" }
    .\bin\ghostid.exe diff --before-policy $after --after-policy $after `
        --contract "$lab/contract.json" --identities "$lab/candidates.json" `
        --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Unexpected persistence exit $code" }
}
```

### macOS/Linux

Python 3 is used only to inspect the manifest/hash, not by the collector:

```sh
go build -o bin/ghostid ./cmd/ghostid || exit "$?"
go build -o bin/ghostid-aws ./cmd/ghostid-aws || exit "$?"
lab="$PWD/bin/lab-immutable"
role=$(cat "$lab/role.txt") || exit "$?"
account=$(printf '%s' "$role" | cut -d: -f5)
profile=ghostid-readonly

policy_from_bundle() {
  python3 - "$1" "$role" <<'PY'
import hashlib, json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
m = json.loads((root / "collection.json").read_text(encoding="utf-8"))
assert m["status"] == "complete", "Inspect incomplete collection.json"
rows = [r for r in m["roles"] if r["arn"] == sys.argv[2]]
assert len(rows) == 1 and rows[0]["status"] == "collected"
p = rows[0]["policy"]
assert re.fullmatch(r"roles/[0-9a-f]{64}/trust-policy\.json", p["file"])
path = root / p["file"]
assert hashlib.sha256(path.read_bytes()).hexdigest() == p["sha256"]
print(path.resolve())
PY
}
collect_lab() {
  if ./bin/ghostid-aws collect --aws aws --profile "$profile" \
      --account-id "$account" --region us-east-1 --role "$role" --out "$1"; then
    code=0
  else code=$?; fi
  [ "$code" -eq 0 ] || {
    printf 'Collection exit %s; inspect available manifest\n' "$code" >&2
    return "$code"
  }
  policy_from_bundle "$1"
}
before=$(collect_lab "$PWD/bin/aws-narrow") || exit "$?"
for format in json text; do
  if ./bin/ghostid check --policy "$before" --contract "$lab/contract.json" \
      --identities "$lab/candidates.json" --role "$role" --format "$format"; then
    code=0
  else code=$?; fi
  [ "$code" -eq 0 ] || exit 3
done

# Continue only after a separately authorized broad-trust change.
after=$(collect_lab "$PWD/bin/aws-broad") || exit "$?"
for format in json text; do
  if ./bin/ghostid check --policy "$after" --contract "$lab/contract.json" \
      --identities "$lab/candidates.json" --role "$role" --format "$format"; then
    code=0
  else code=$?; fi
  [ "$code" -eq 1 ] || exit 3
  if ./bin/ghostid diff --before-policy "$before" --after-policy "$after" \
      --contract "$lab/contract.json" --identities "$lab/candidates.json" \
      --role "$role" --format "$format"; then code=0; else code=$?; fi
  [ "$code" -eq 1 ] || exit 3
  if ./bin/ghostid diff --before-policy "$after" --after-policy "$after" \
      --contract "$lab/contract.json" --identities "$lab/candidates.json" \
      --role "$role" --format "$format"; then code=0; else code=$?; fi
  [ "$code" -eq 0 ] || exit 3
done
```

After separately reviewed corrected trust, collect to fresh `bin/aws-corrected`,
use its verified policy for check (exit 0) and broad-to-corrected diff (exit 0).
The experimental row must retain explicit_deny and `/Statement/1`.

With the preceding PowerShell functions/variables still available:

```powershell
$corrected = Collect-Lab (Join-Path (Get-Location) 'bin/aws-corrected')
foreach ($format in @('json', 'text')) {
    .\bin\ghostid.exe check --policy $corrected --contract "$lab/contract.json" `
        --identities "$lab/candidates.json" --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Unexpected corrected exit $code" }
    .\bin\ghostid.exe diff --before-policy $after --after-policy $corrected `
        --contract "$lab/contract.json" --identities "$lab/candidates.json" `
        --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Unexpected correction diff exit $code" }
}
```

For the preceding macOS/Linux setup:

```sh
corrected=$(collect_lab "$PWD/bin/aws-corrected") || exit "$?"
for format in json text; do
  if ./bin/ghostid check --policy "$corrected" --contract "$lab/contract.json" \
      --identities "$lab/candidates.json" --role "$role" --format "$format"; then
    code=0
  else code=$?; fi
  [ "$code" -eq 0 ] || exit 3
  if ./bin/ghostid diff --before-policy "$after" --after-policy "$corrected" \
      --contract "$lab/contract.json" --identities "$lab/candidates.json" \
      --role "$role" --format "$format"; then code=0; else code=$?; fi
  [ "$code" -eq 0 ] || exit 3
done
```

| Lab mode | Checked | Approved access | Violations | Not admitted | Check exit |
|---|---:|---:|---:|---:|---:|
| narrow | 6 | 1 | 0 | 5 | 0 |
| broad | 6 | 1 | 1 | 4 | 1 |
| corrected | 6 | 1 | 0 | 5 | 0 |

Narrow-to-broad has one added/new violation (diff exit 1). Broad-to-corrected
has one removed/resolved violation (exit 0). Broad-to-broad retains one persistent
violation with no new violation (exit 0). These expectations are verified with
synthetic external CLI fixtures and compiled GhostID in both subject/report
formats; they are not claimed AWS observations.

Prefix discovery replaces `--role "$role"` with explicitly authorized
`--path-prefix /ghostid-lab/` and uses another fresh directory. Inspect every
entry, scope_total and may_have_unseen. Checking one retained file from a partial
bundle is an individual finite-candidate result, not an account-wide clean result.
Hashes verify local consistency; changing both manifest and file defeats that
check because there is no signature/ownership authentication.

## Verification

Normal tests use synthetic external processes, require no AWS installation or
credentials and make no network requests. Existing [code CI](ci.md) runs them
on Ubuntu/Windows, including compiled collector/core-command consumption.
Workflows, permissions and the Block 10 protected-control gate are unchanged.

```sh
gofmt -l .                  # require no filenames
go vet ./...
go test -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...
```

Optional installed-tool protocol test (dummy credentials, loopback service only):

```powershell
$env:GHOSTID_AWSCOLLECT_AWSCLI = 'C:\path\to\verified\aws.exe'
go test -count=1 ./internal/awscollect -run '^TestInstalledCLIProtocol$'
$code = $LASTEXITCODE
Remove-Item Env:GHOSTID_AWSCOLLECT_AWSCLI
if ($code -ne 0) { throw 'Synthetic protocol verification failed' }
```

An enabled test with a missing/wrong tool fails; normal tests skip this optional
installed-tool probe. No ordinary CI credentials, OIDC grants, live scans or
artifact uploads are added. Live collection remains separately authorized.
