# Read-only GitHub collection (Block 14)

`ghostid-github` captures explicitly selected github.com repositories and exports
inputs for the unchanged offline [generator](inventories.md). It makes only
bounded authenticated GET requests to `https://api.github.com`. It does not
evaluate trust, approve identities, request OIDC tokens, change settings, execute
workflow files or probe AWS.

Implementation verification uses synthetic account-free responses and the real
compiled GhostID. Delivery is **implementation_ready**. Live GitHub collection
has **not been run**. A separately
authorized bounded read, inspected artifacts and offline consumption are required
for **live_collection_verified**. That evidence does not establish token issuance
or role assumption; [controlled live verification](live-verification.md) is separate.

## Build, authentication and explicit request

Go 1.23 or later, standard library only:

```sh
go build -o bin/ghostid ./cmd/ghostid
go build -o bin/ghostid-github ./cmd/ghostid-github
# Windows: append .exe to both output names.
```

```text
ghostid-github collect --request FILE --out FRESH_DIRECTORY [--token-env GH_TOKEN]
```

The token is read once from the selected environment variable; `GH_TOKEN` is the
default. Configure that variable privately through your local credential tooling.
No example requires entering token bytes into command arguments or a saved file.
Missing/empty authentication fails; there is no anonymous fallback, login,
token creation, automatic token substitution or GitHub CLI dependency.

Use a fine-grained personal access token or an existing GitHub App installation
token with access to every selected repository. Select only the needed
repositories. Fine-grained tokens have resource-owner limitations, and private
organization access may require owner approval/SSO authorization. The collector
does not create or verify those grants.

| Selected-repository data | Read permission |
|---|---|
| Repository identity | Metadata |
| Branches, tags, Git commits/trees/blobs | Contents |
| Environments, repository OIDC settings, workflow catalog | Actions |

No administration/write permission is requested for these reads. See official
[repository](https://docs.github.com/en/rest/repos/repos),
[branch](https://docs.github.com/en/rest/branches/branches),
[environment](https://docs.github.com/en/rest/deployments/environments),
[OIDC](https://docs.github.com/en/rest/actions/oidc) and
[workflow](https://docs.github.com/en/rest/actions/workflows) endpoint permissions.
A 404 can mask private access; it never becomes a successful empty result.

Copy and edit [the synthetic selection](../examples/github/selection.json). These
repository names/account values are examples, not a statement that those targets
exist or are authorized for collection:

```json
{
  "version": 1,
  "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
  "audiences": ["sts.amazonaws.com"],
  "repositories": [
    {
      "repository": "ghostid-lab/production-deploy",
      "subjectFormat": "auto",
      "includePullRequestProbe": false
    },
    {
      "repository": "ghostid-lab/experimental",
      "subjectFormat": "auto",
      "includePullRequestProbe": false
    }
  ]
}
```

All shown fields are required with exactly these types. Optional per-repository
`expectedOwnerId` and `expectedRepositoryId` are canonical positive decimal
strings; nulls/numbers are rejected. The shared strict decoder rejects duplicate
keys, trailing data, invalid Unicode and excessive nesting. Version must be the
integer token `1`; unknown request fields are errors.

Audiences must be nonempty/distinct strings and retain request order. Provider
shape uses the existing GitHub-provider predicate. Provider/audiences are declared
analysis parameters, not observed token claims. Reviewing [AWS provider
metadata](aws-collection.md) does not approve an audience or justify automatically
choosing the first client ID.

Repositories use `OWNER/NAME`, without URL, `.git` suffix, escapes, whitespace,
wildcards or extra components. Owners use 1–39 ASCII letters/digits/hyphens,
starting/ending alphanumeric; names use 1–100 letters/digits/underscore/dot/hyphen,
excluding `.`/`..`. These deliberate local boundaries do not cover every possible
GitHub naming variant. Duplicate lookups are rejected case-insensitively, along
with duplicate expected repository IDs and conflicting owner-ID expectations.

Only explicit selections are visited. There is no org-wide discovery, Enterprise
host, repository clone, every-branch workflow crawl or reusable-workflow crawl.

## Reads, identity and subject mode

The client pins `X-GitHub-Api-Version: 2026-03-10`, JSON Accept and a fixed
`ghostid-github/1` User-Agent. TLS verification stays enabled; proxies and automatic
redirects are disabled. Response headers are capped at 64 KiB. A retired API
version fails rather than falling back.
[Supported API versions](https://docs.github.com/en/rest/about-the-rest-api/api-versions)

The allowlist is repository metadata; branches and the selected default branch;
tags; environments; repository `actions/oidc/customization/sub`; workflow catalog;
and pinned Git commits/trees/blobs. No user, organization-settings, secret,
variable, run, artifact, permission-management or token endpoint is called.
API-returned URLs are ignored except strictly validated pagination links.

Initial metadata binds canonical full name, owner/name and numeric IDs to the
selection. Only spelling differences in ASCII case are accepted. Output uses the
returned spelling. Renamed/transferred aliases, unexpected expected IDs and
conflicting identities are errors. API numeric IDs are positive integer tokens
converted directly to strings, without float64, rounding or machine-ID conversion;
the local maximum is 128 digits.

After each capture, metadata, the default reference and consumed OIDC facts are
read again. Identity changes cause exit 3; relevant default-ref/settings changes
cause exit 2. Unavailable closing reads prevent that repository's inventory use.
Unaffected repositories can remain in an explicitly partial inventory. Archived
and disabled flags are descriptive, never approval or context filters.

Reads are not atomic. Bracketing facts/times detect some drift, not every change
between requests, and do not prove simultaneous existence of all contexts.

### Subject resolution table

The official [OpenAPI response
schema](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.json)
describes `sub_claim_prefix` as the current repository subject prefix.
The collector structurally binds that prefix to returned names/IDs. It does not
construct subjects. `use_immutable_subject` is an opt-in observation, including
organization fallback; false/absence does not establish legacy mode.

| Settings | Request | Outcome |
|---|---|---|
| Default true; exact legacy prefix | auto/legacy | legacy, `api_verified` |
| Default true; exact immutable prefix with matching IDs | auto/immutable | immutable, `api_verified` |
| Supported prefix contradicts explicit mode | explicit | blocked, incomplete |
| Default true; prefix absent, no contradiction | explicit legacy/immutable | `operator_declared` qualification |
| Same missing prefix | auto | unresolved, blocked |
| Prefix absent; immutable opt-in true | legacy | conflict, blocked |
| Prefix absent; immutable opt-in true | immutable | operator declaration, not automatic resolution |
| Immutable prefix; opt-in false | compatible | accept effective prefix |
| Legacy prefix; opt-in true | any | conflicting facts, blocked |
| Default false, even keys `["repo","context"]` | any | custom/inherited unsupported |
| Default absent, unavailable settings or unknown prefix | any | unknown/unsupported, blocked |
| Present consumed field with wrong type | any | protocol error |

Missing facts are null in the projection; present null/wrong types are errors.
When default true, claim-key observations are preserved but ignored for template
selection. No creation-date, rename-history or owner-type inference is used.
Organization settings are not fetched to resolve inheritance.

`operator_declared` can accompany complete collection and exit 0 if all requested
observations succeeded. Review this qualification: it is not API or JWT
verification. [GitHub subject-format reference](https://docs.github.com/en/actions/reference/security/oidc)

## Contexts, workflows and inventory readiness

Branches/tags retain raw short names and observed commit SHAs. Environments
retain literal names/IDs; existence is not permission to deploy. A default-branch
label alone adds no branch. A pull-request context is added only for an explicit
true flag, labelled `declared_potential_context_probe`; no PRs/triggers are queried.

The inventory orders canonical full names bytewise, then branches, tags,
environments and optional PR. Names within each kind are sorted bytewise.
Raw case, Unicode, whitespace, slashes, colons and literal percent text are
preserved. There is no environment × branch × event product. Only the unchanged
generator constructs subjects and escapes metadata colons. Legacy rows omit IDs;
immutable rows use fetched decimal-string IDs.

### Pinned source, without YAML interpretation

The catalog preserves workflow IDs/names/paths/states, including disabled entries.
It is distinct from source coverage. The collector resolves the observed default
branch, fetches its commit/root tree and walks only root → `.github` → `workflows`
with nonrecursive Git-tree GETs. It captures immediate `.yml`/`.yaml` regular blobs
in modes `100644`/`100755` at that commit.

It never follows symlinks, submodules, nested workflow directories, catalog URLs or
mutable download URLs. Truncated/failed trees cannot prove directory absence.
Successful empty branch/tag observations, followed by a closing absence check,
are recorded separately from failed or absent-directory reads.

Blob base64, sizes and Git SHA-1 object identity are checked; exported exact bytes
also receive SHA-256. This block supports lowercase 40-character Git SHA-1 object
IDs. Files have opaque `.bin` names and are never executed, rendered or parsed.
Known uncaptured workflow paths retain mode/blob/size and a fixed failure code.
Names with catalog-only/source-only relationships are recorded without invented
source fetches. [Git trees](https://docs.github.com/en/rest/git/trees),
[Git blobs](https://docs.github.com/en/rest/git/blobs)

Source coverage is default-branch-only, independently of branch/tag contexts.
Nothing establishes id-token permissions, triggers, expressions, matrices,
environment eligibility, reusable-workflow behavior, runner availability, token
issuance, attacker control or AWS role assumption.

### Full versus partial inventory

`inventory.json` is published only for complete collection with all requested
scope represented and a valid nonempty inventory. Any incomplete/error run can
publish a usable subset only as `inventory.partial.json`, including when only
workflow coverage failed. Unresolved/custom modes, binding/stability failures and
zero-context rows are excluded explicitly. No usable nonempty inventory means no
inventory file.

The combined export is validated by the existing inventory parser and its
10,000-row cap before deduplication. An oversized export yields no inventory;
the collector never drops matching/nonmatching contexts or samples to fit.
Reduce explicit scope instead. No candidates or approval contracts are generated.

Manifest provenance maps every exported repository/context pointer to its
selection, projected metadata/operation/page, SHA/ID where applicable and mode
source. Future candidate pointers refer to the saved generated array: generator
deduplication means a direct one-to-one provenance join must not be invented.

## Bounds, failures and bundle schema

Requests are sequential and paced at least one second apart. Lists use 100 rows
per page and follow validated same-origin `rel=next` links, including GitHub's
bound numeric-repository routes. Page must advance by one; endpoint/query scope
cannot change. Empty/short continued pages are not exhaustion. Complete pages
are validated before accepting rows. Duplicates prevent completeness; conflicts
are protocol errors and conflicting contexts are excluded.
Advertised totals are retained in observation order, including detected changes.
[Pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api)

| Fixed local limit | Value |
|---|---:|
| Request bytes | 512 KiB |
| Repositories / audiences | 50 / 32 |
| Rows per page / pages per list | 100 / 100 |
| Branch/tag/environment rows per repository/list | 5,000 |
| Known observed contexts per run | 10,000 |
| Workflow catalog rows per repository | 1,000 |
| Workflow blobs per repository / run | 200 / 1,000 |
| Entries per nonrecursive tree | 10,000 |
| One decoded blob / all workflow bytes | 1 MiB / 32 MiB |
| One response / all response bytes | 8 MiB / 128 MiB |
| Published bundle | 64 MiB |
| Request / overall deadline | 30 seconds / 15 minutes |
| Attempts per operation / run | 3 / 2,000 |

Qualified transport timeouts/interruption and HTTP 500/502/503/504 retry after
one/two seconds. 429, or 403 with explicit rate signals, respects the later
Retry-After/reset time; absent timing on 429 waits 60/120 seconds. Required waits
over 120 seconds, beyond deadline or beyond retry budget stop further collection.
No ordinary authorization/404/protocol/TLS retry or API-version fallback occurs.
[Rate-limit handling](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)

Request starts/attempts are collector observations, not a claim about GitHub's
internal work. Failed pagination retains accepted facts with unknown total and
`may_have_unseen=true`. Unseen rows are never counted as failed observations.

| Outcome | Exit / publication |
|---|---|
| Complete requested scope, usable inventory, qualifications recorded | 0, complete bundle |
| Missing permission/404, unsupported mode, drift, exhausted retry/rate/limits, no usable inventory | 2, partial bundle |
| Authentication 401, malformed protocol, invalid redirect/link, retired API, TLS or identity binding failure | 3, error bundle with retained validated evidence |
| Invalid arguments/request/token/output preflight | 3, no bundle |
| Write/hash/cleanup/publication failure | 3, no final bundle |

Error outranks partial. Repository binding failures exclude that repository but
do not invalidate unaffected captures. Authentication/origin/security failures
stop further requests. Exit 1 is unused; collection is not a security verdict.

```text
collection.json
inventory.json OR inventory.partial.json       # only when usable
repositories/<selection-sha256>/metadata.json
repositories/<selection-sha256>/workflows/<source-path-sha256>.bin
```

The selection key hashes the lowercase requested lookup; source paths are mapped
in the manifest and never used as local filenames. Metadata files contain an
allowlisted projection captured before final inventory assignment; the final
manifest is authoritative for inclusion/status/counts.

Version-1 manifest fields, in order:

| Field | Meaning |
|---|---|
| version, status, exit_code | Integer 1; complete/partial/error and 0/2/3 |
| analysis_performed, scope | false; selected_repositories_default_branch_workflows |
| request | Exact input SHA-256 and declared selection/analysis parameters |
| authentication, api, collector | environment_bearer; origin/version; build/Go/VCS facts |
| started_at, finished_at, limits | UTC capture times and fixed bounds |
| counts | Repository/context partitions, workflows, pages, attempts, captured bytes |
| repositories | Requested/canonical identities, closing facts, OIDC/mode, endpoint coverage, source artifacts and inclusion |
| inventory | full/partial/unavailable; nullable artifact/hash/expanded rows, included/excluded keys and pointer provenance |
| operations | Ordered attempts, endpoint/page/times/status, safe outcomes/request IDs/rate/wait facts |
| issues | Sorted structured unresolved codes with stage/entity/page/attempt/severity |
| qualifications | Declared assumptions, PR probes, non-atomic/default-branch/declared-parameter limitations |

Arrays are always arrays; unavailable facts are null (optional fields inside the
original request retain omission). Consumed ID facts are strings. Unknown API
fields are decoded strictly and discarded. No raw responses, bearer tokens,
credential/configuration files, token-variable names, arbitrary error messages,
HTTP traces or environment dumps are published. Credential reflection blocks
affected output; reflected manifest facts prevent publication rather than leak.

Required partitions:

```text
repositories_selected = repositories_complete + repositories_partial
                      + repositories_error + repositories_not_attempted
repositories_selected = inventory_repositories_included + inventory_repositories_excluded
known_contexts = observed_contexts + declared_pr_probes
known_contexts = inventory_contexts_included + inventory_known_contexts_excluded
```

Known contexts exclude unseen rows; declared PR probes are separate observations
of operator intent, not API-observed PRs. There is no generated candidate count.

Fresh sibling staging, exclusive reservation, temporary/synced writes, hash
checks and a last-written manifest precede atomic publication. Existing paths,
traversal, UNC/device/reserved Windows names and symlink/reparse ancestors fail.
Unix directories/files use 0700/0600. Windows inherits ACLs: choose a user-private
parent; POSIX modes do not guarantee Windows privacy. Treat workflow/internal
metadata as sensitive and keep output out of ordinary PR uploads.

Cancellation can publish prior verified facts only as error/partial evidence,
never a complete full inventory. Hard termination can leave exact sibling
`.ghostid-github-staging-*`, `.ghostid-github-private-*` directories and the
`<out>.ghostid-lock` reservation. After confirming no process owns them, remove
only those exact paths. A publication failure has no final bundle; never reuse
an old directory. The parent filesystem is trusted, not adversarially modified.

Hashes establish local consistency, not signed GitHub/AWS attestations.

## Review and offline consumption

Use an independently authored [contract](contracts.md), explicitly selected
[AWS policy exports](aws-collection.md) and one generated array. Collection is
not approval. Core check/diff do not validate manifests/provider metadata
automatically. A clean finite-candidate result is not organization-wide safety.
For [diff](diff.md), freeze the same contract/candidate bytes on both sides;
persistent violations retain regression exit 0.

These examples use independently prepared `bin/aws-narrow` and `bin/aws-broad`
bundles from authorized reads. They do not deploy or change trust. Replace paths
and the contract with reviewed inputs. Actual verdict exits depend on those
inputs; exits 0–2 are reported, not treated as preparation failure.

### Windows PowerShell 5.1 / 7

Assume the selected token variable is already configured privately:

```powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Core build failed' }
go build -o bin/ghostid-github.exe ./cmd/ghostid-github
if ($LASTEXITCODE -ne 0) { throw 'Collector build failed' }

$out = Join-Path (Get-Location) 'bin/github-capture'
.\bin\ghostid-github.exe collect --request selection.json --out $out
$collectExit = $LASTEXITCODE
if ($collectExit -ne 0) { throw "Collection exit $collectExit; inspect any collection.json" }
$m = Get-Content (Join-Path $out 'collection.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($m.status -cne 'complete' -or $m.inventory.readiness -cne 'full' -or
    $m.inventory.artifact.file -cne 'inventory.json') { throw 'Not a full inventory' }
$m.qualifications | Format-Table  # Review operator declarations and coverage limits.
$inventory = Join-Path $out 'inventory.json'
$hash = (Get-FileHash -LiteralPath $inventory -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -cne $m.inventory.artifact.sha256) { throw 'Inventory hash mismatch' }

function Save-GhostCandidates([string]$InventoryPath, [string]$CandidatePath) {
    $before = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $lines = & .\bin\ghostid.exe generate --inventory $InventoryPath
        $code = $LASTEXITCODE
        if ($code -ne 0) { throw "Generation exit $code" }
        [IO.File]::WriteAllText($CandidatePath, ($lines -join "`n") + "`n",
            [Text.UTF8Encoding]::new($false))
    } finally { [Console]::OutputEncoding = $before }
}

$contract = 'testdata/contracts/prod-main.json' # Supply independent reviewed intent.
$role = (Get-Content $contract -Raw -Encoding UTF8 | ConvertFrom-Json).roleArn
$candidates = Join-Path $out 'candidates.json'
Save-GhostCandidates $inventory $candidates

function Read-CollectedPolicy([string]$Bundle, [string]$RoleArn) {
    $c = Get-Content (Join-Path $Bundle 'collection.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($c.status -cne 'complete') { throw 'Review incomplete AWS collection first' }
    $rows = @($c.roles | Where-Object { $_.arn -ceq $RoleArn })
    if ($rows.Count -ne 1 -or $rows[0].status -cne 'collected') { throw 'Role missing' }
    $p = $rows[0].policy
    if ($p.file -cnotmatch '^roles/[0-9a-f]{64}/trust-policy\.json$') { throw 'Unsafe path' }
    $path = Join-Path $Bundle $p.file
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $p.sha256) { throw 'Policy hash mismatch' }
    return $path
}
$beforePolicy = Read-CollectedPolicy 'bin/aws-narrow' $role
$afterPolicy = Read-CollectedPolicy 'bin/aws-broad' $role
foreach ($format in @('json','text')) {
    .\bin\ghostid.exe check --policy $afterPolicy --contract $contract `
        --identities $candidates --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -eq 3) { throw 'Check failed' }
    "check format=$format exit=$code"
    .\bin\ghostid.exe diff --before-policy $beforePolicy --after-policy $afterPolicy `
        --contract $contract --identities $candidates --role $role --format $format
    $code = $LASTEXITCODE
    if ($code -eq 3) { throw 'Diff failed' }
    "diff format=$format exit=$code"
}
```

### macOS / Linux

Python 3 below only inspects manifests/hashes. Token bytes never enter the script:

```sh
go build -o bin/ghostid ./cmd/ghostid || exit "$?"
go build -o bin/ghostid-github ./cmd/ghostid-github || exit "$?"
out="$PWD/bin/github-capture"
if ./bin/ghostid-github collect --request selection.json --out "$out"; then
  collect_exit=0
else
  collect_exit=$?
fi
[ "$collect_exit" -eq 0 ] || { printf 'Inspect collection, exit %s\n' "$collect_exit" >&2; exit "$collect_exit"; }
inventory=$(python3 - "$out" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
m = json.loads((root / 'collection.json').read_text(encoding='utf-8'))
assert m['status'] == 'complete' and m['inventory']['readiness'] == 'full'
p = m['inventory']['artifact']
assert p['file'] == 'inventory.json'
path = root / p['file']
assert hashlib.sha256(path.read_bytes()).hexdigest() == p['sha256']
print(json.dumps(m['qualifications'], ensure_ascii=True), file=sys.stderr)
print(path)
PY
) || exit 3
# Review the printed qualifications before continuing.
contract=testdata/contracts/prod-main.json
role=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["roleArn"])' "$contract") || exit 3
candidates="$out/candidates.json"
if generated=$(./bin/ghostid generate --inventory "$inventory"); then
  printf '%s\n' "$generated" > "$candidates" || exit "$?"
else
  code=$?; exit "$code"
fi
policy_from_bundle() {
  python3 - "$1" "$role" <<'PY'
import hashlib, json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
m = json.loads((root / 'collection.json').read_text(encoding='utf-8'))
assert m['status'] == 'complete'
rows = [r for r in m['roles'] if r['arn'] == sys.argv[2]]
assert len(rows) == 1 and rows[0]['status'] == 'collected'
p = rows[0]['policy']
assert re.fullmatch(r'roles/[0-9a-f]{64}/trust-policy\.json', p['file'])
path = root / p['file']
assert hashlib.sha256(path.read_bytes()).hexdigest() == p['sha256']
print(path.resolve())
PY
}
before=$(policy_from_bundle bin/aws-narrow) || exit 3
after=$(policy_from_bundle bin/aws-broad) || exit 3
for format in json text; do
  if ./bin/ghostid check --policy "$after" --contract "$contract" \
      --identities "$candidates" --role "$role" --format "$format"; then
    code=0
  else code=$?; fi
  [ "$code" -le 2 ] || exit "$code"
  printf 'check format=%s exit=%s\n' "$format" "$code"
  if ./bin/ghostid diff --before-policy "$before" --after-policy "$after" \
      --contract "$contract" --identities "$candidates" --role "$role" --format "$format"; then
    code=0
  else code=$?; fi
  [ "$code" -le 2 ] || exit "$code"
  printf 'diff format=%s exit=%s\n' "$format" "$code"
done
```

Review partial bundles independently. Choosing `inventory.partial.json` knowingly
reduces coverage; it must never be relabelled as a full inventory. No pipeline
above changes OIDC/repository/IAM settings. Ordinary [CI](ci.md) uses account-free
fixtures, never a GitHub token or automatic snapshot upload.
