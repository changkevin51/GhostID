# Code CI and policy regression gate

Block 14's optional [GitHub collector](github-collection.md) adds synthetic
account-free tests only. Workflows/gate controls are unchanged; no token,
scheduled collection, live GitHub request or snapshot upload is added.

Block 13's optional [AWS collector](aws-collection.md) is covered by account-free
tests and native compiled-command tests in the existing code jobs. No collector
credentials, OIDC permissions, live scans or bundle uploads are configured; the
policy gate and workflow definitions remain unchanged.

Block 10 adds developer orchestration and two independent GitHub Actions
workflows. It adds no public GhostID command or input schema. Existing evaluator,
checker, generator, Terraform adapter, diff and text-report behavior is unchanged.
The example inputs are synthetic and undeployed.

## Workflows and trust boundary

`Code CI` runs on main-targeted PRs, main pushes and manual dispatch. Its
stable jobs are **Code verification (Ubuntu)** and **Code verification (Windows)**,
using ubuntu-24.04 and windows-2025. Both use Go 1.27.2, a 20-minute timeout,
and the same PowerShell formatting/vet/offline uncached tests/native builds.
Formatting fails for a native error or any returned filename. PR code is checked
out at its event head SHA; pushes/manual runs use their exact event SHA.

`Policy gate` runs only on main-targeted PRs, in the independent
**Policy regression** Ubuntu job. There are no code-job binary/cache/artifact
dependencies. Both workflows include opened, synchronize, reopened,
ready_for_review and edited PR events, without draft skips or path filters.
Separate concurrency groups cancel superseded runs; cancellation is not analysis.

Both workflows have only `contents: read`. They use no secrets, custom tokens,
OIDC grants, PR writes, privileged triggers, self-hosted runners or credentials
persisted by checkout. LFS and submodule checkout are disabled; setup-go caching
is disabled. Infrastructure pins were verified against official releases:

| Action | Release | Commit |
|---|---|---|
| checkout | [v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| setup-go | [v7.0.0](https://github.com/actions/setup-go/releases/tag/v7.0.0) | `b7ad1dad31e06c5925ef5d2fc7ad053ef454303e` |
| upload-artifact | [v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |

Toolchain/action acquisition needs network access. GhostID evaluation and helper
child analysis use no credentials or network services; builds/tests use
`GOPROXY=off GOTOOLCHAIN=local` after toolchain setup. The module remains Go 1.23
and standard-library-only. See [runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners),
[Go downloads](https://go.dev/dl/) and [action pinning guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Exact revision inputs

| Data or executable | Source |
|---|---|
| Before policy | Event `pull_request.base.sha` |
| After policy | Event `pull_request.head.sha` |
| Contract, inventory, role, configuration | Base |
| Helper and evaluator | Built from base |
| Candidate array | Generated once from base inventory |

The gate checks out base and proposed revisions into separate directories in the
base repository. It verifies full lowercase 40-character commit SHAs and exact
HEADs, then builds both binaries with `-buildvcs=true` and `GOWORK=off`,
outside the base checkout. It never substitutes a merge ref, latest branch,
moving PR ref, arbitrary merge base or head implementation. Unavailable fork or
force-pushed SHAs fail acquisition. See [PR checkout behavior](https://github.com/actions/checkout#checkout-pull-request-head-commit-instead-of-merge-commit).

The helper reads NUL-delimited Git tree records and exact blobs with replacement
objects disabled and literal pathspec handling. Paths are selected by exact
lookup, including spaces/punctuation. Only regular blob modes 100644/100755 can
be consumed; missing paths, symlinks, submodules and Git LFS pointers fail.
Working files, checkout filters and stale smudged bytes never substitute for blobs.
See [Git trees](https://git-scm.com/docs/git-ls-tree) and [blob reads](https://git-scm.com/docs/git-cat-file).

Before running the evaluator, the helper hashes it and reads its
[embedded Go build information](https://pkg.go.dev/debug/buildinfo): the package
must be `github.com/changkevin51/ghostid/cmd/ghostid`, VCS must be Git, revision
must equal the base SHA, and `vcs.modified` must be false. Missing, wrong or dirty
stamps fail. This checks artifact consistency; it is not a signature system.

Both policies are user-declared for the bound role. Raw documents do not verify
policy ownership in AWS. [Contract binding](contracts.md) and [diff semantics](diff.md)
remain the existing fixed-input model.

## Configuration and protected controls

The fixed base path is `examples/ci/gate.json`:

```json
{
  "version": 1,
  "policy": "examples/ci/trust-policy.json",
  "contract": "examples/ci/contract.json",
  "inventory": "examples/ci/inventory.json",
  "roleArn": "arn:aws:iam::123456789012:role/production-deploy"
}
```

The shared strict decoder rejects duplicate keys/trailing data/invalid Unicode.
Exactly these five fields and integer version 1 are required. Paths must be
nonempty canonical repository-relative strings: no absolute/drive paths,
backslashes, NUL, empty, dot or parent components. Spaces are data. Policy must
be separate from protected controls. Role binding is enforced by the unchanged
diff command after the complete policy/contract inputs are validated.

Protected controls are the configured contract/inventory, fixed gate.json,
all files beneath cmd/ghostid-ci and internal/cigate, and both workflow files.
Bytes, modes, additions and deletions are compared by their Git object manifests.
Any difference requires separate review and exits 3. Usable policy analysis
continues with **base controls**, retaining genuine findings. Documentation and
unrelated code changes do not change controls.

Expanded inventories can reveal access already admitted historically; assess
the current policy with an explicit `check` when reviewing such changes.
Regression-only comparison does not establish current compliance.

## Helper and collection protocol

```text
ghostid-ci --base-root <checkout> --head-root <checkout>
           --base-sha <full-sha> --head-sha <full-sha>
           --binary <base-built-ghostid> --out <reports>
           [--artifact-name <safe-name>]
```

All six primary arguments are required. The artifact default is
`local-ci-reports`; labels contain 1–100 ASCII letters/digits/hyphens, beginning
with a letter/digit. Output must be fresh; existing candidates/diff reports or
unexpected files are rejected. Workflow seed ci.json/summary.md and diagnostics
are allowed. No prior candidate/report bytes are reused.

Private snapshots are copied from Git blobs into a fresh temporary directory
outside artifacts, removed after collection. A five-minute context deadline
covers helper orchestration. All child calls use executable argument arrays,
never a shell. Generation runs once; exit 0, empty stderr and the existing
nonempty candidate parser are required. Those exact bytes are published and
hashed. Diff JSON and text run with the same snapshot paths/candidates, including
after expected nonzero verdicts. Raw child output is stored only in diagnostics.

For native exits 0–2, JSON is decoded strictly and validated through a small
projection: version/scope/role, recognized statuses, required nonnegative integer
counts, row lengths, partitions, side totals, and native verdict consistency.
No policy evidence interpreter, matcher, approval recalculation or transition
classifier is added. Known after violations with unknown before outcomes do not
need to equal new plus persistent findings. Text must be printable ASCII/LF with
the matching status header/footer, and native JSON/text exits must agree.
Invalid/partial output remains diagnostic, never a fabricated report. A valid
JSON report can survive a text failure, but the collection still fails.

| Effective condition | Helper exit |
|---|---:|
| Acquisition/build/generation/protocol/report/output failure | 3 |
| Control change (usable analysis retained) | 3 |
| Genuine diff input/execution error | 3 |
| Matching indeterminate JSON/text verdicts | 2 |
| Matching new-violation verdicts | 1 |
| Matching no-new verdicts, no control/orchestration error | 0 |

All nonzero codes fail CI. Persistent violations remain visible with exit 0.
The original child exits and all collected errors remain in metadata even if a
higher-priority error determines the final gate result.

## Artifacts, metadata and summary

Only the dedicated report directory is uploaded:

```text
ci.json
summary.md
candidates.json       (successful generation only)
diff.json             (valid genuine report only)
diff.txt              (valid genuine report only)
diagnostics/
```

No snapshots, binaries, repositories or environment dumps are uploaded.
Artifact names are `ghostid-policy-<run_id>-<run_attempt>`, with seven-day
retention, no overwrite and missing files treated as an error.

CI metadata is independent of unchanged GhostID JSON schemas:

| Fields | Meaning |
|---|---|
| version | 1 |
| status | passed, new_violations, indeterminate, analysis_error, control_change, orchestration_error, initialization_unavailable |
| stage | initialization, acquisition, build, snapshot, generate, diff, report, complete |
| base_sha, head_sha | Requested/verified full SHAs, or null when invalid/unavailable |
| evaluator_sha, evaluator_sha256, evaluator_dirty | Observed stamp/hash, or null when unavailable |
| config | Validated base paths/declared role, or null |
| inputs | Deterministically sorted revision/path/mode/blob_id/sha256/consumed records |
| controls_changed | Sorted paths, including additions/deletions/mode changes |
| candidate_sha256, candidate_count | Successful generation facts, or null |
| exits | generate, diff_json, diff_text: native integers or null when not started/no native result |
| comparison | Validated status/counts, before_status/after_status, before_violations/after_violations, or null |
| errors | Stage/code/message records |
| gate_exit, artifact_name | Effective helper verdict and validated artifact label |

The bounded summary (at most 8 KiB) reports statuses, exits, exact revisions and
digest, count totals, both checker statuses and remaining violations. It never
includes detailed identities/policy literals or raw error output. Optional labels
are ASCII Go quoted and Markdown/HTML escaped; long optional rows are omitted
whole, with full facts preserved in ci.json. [Text evidence](reporting.md)
preserves detailed literals in diff.txt.

Artifacts are initialized with an honest “analysis not completed” fallback before
checkout/setup. Build output is captured to diagnostics. Missing base helper is
initialization_unavailable; other build failures are orchestration errors.
Collection temporarily captures helper nonzero exits for evidence delivery.
Summary publication, upload and the final verdict run with failure-aware
conditions. Only completed acquisition/build/collection, helper exit 0 and
successful summary/upload steps can pass. Upload success cannot erase a failed
analysis. Metadata describes local collection; hosted success also needs delivery.
Hard cancellation or runner termination can prevent artifacts; no delivery
guarantee is made for killed jobs.

See [GitHub job summaries](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary)
and [artifact upload](https://github.com/actions/upload-artifact).

## Initialization and hosted rollout

Land this as a reviewed initialization change **before making Policy regression
required**. The first PR's base lacks Block 10, so the new gate is expected to
fail initialization; it never falls back to proposed code/controls. Main pushes
and manual dispatch run only code verification, with no invented regression
baseline. Later control updates need a separately reviewed maintainer exception.

After initialization, the owner enables Actions and the three pinned official
actions, confirms private-repository quota and fork approval settings, and:

1. Opens an unrelated-change PR; both code jobs and the gate should pass.
2. Opens a policy-only broadening PR; experimental /5 should be a new violation,
   exit 1, with summary and downloadable JSON/text evidence.
3. Opens a correction PR restoring narrow behavior or adding the supported Deny.
4. Tries unsupported/malformed policy proposals; they fail incomplete/error.
5. Inspects summaries/artifacts, then optionally requires the stable job names.

Before approving fork runs, review proposed workflows. Usage/storage/billing
depends on the account and repository settings. See [fork events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflows-in-forked-repositories)
and [Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage).

Protect helpers/workflows/controls through maintainer review or available
repository rules. A PR-defined workflow remains changeable by its PR; this is
not a privileged or tamper-proof enforcement service. GhostID does not enable
repository protection automatically. Hosted exact-revision/fork acquisition and
artifact delivery require a real authorized run; local tests do not verify them.

## Local clean-snapshot demonstration

After reviewed initialization exists, run from the repository root. Each demo
uses fresh disposable clones/output; it commits only inside its disposable
proposed clone, never pushes or opens a PR. Build outputs are outside the clean
base clone, so unrelated untracked files do not create a dirty evaluator stamp.

### Windows PowerShell

```powershell
$env:Path = "C:\Program Files\Go\bin;$env:Path"
$repo = (Get-Location).Path
$base = (& git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve base' }
$demo = Join-Path $repo 'bin/ci-demo'
$baseRoot = Join-Path $demo 'base'
$headRoot = Join-Path $demo 'proposed'
$trustedBin = Join-Path $demo 'trusted-bin'
$out = Join-Path $demo 'reports'
if (Test-Path -LiteralPath $demo) { throw 'Choose a fresh demo directory' }
[void][IO.Directory]::CreateDirectory($trustedBin)
git clone --no-hardlinks --no-checkout $repo $baseRoot
if ($LASTEXITCODE -ne 0) { throw 'Base clone failed' }
git -C $baseRoot checkout --detach $base
if ($LASTEXITCODE -ne 0) { throw 'Base checkout failed' }
git clone --no-hardlinks --no-checkout $repo $headRoot
if ($LASTEXITCODE -ne 0) { throw 'Head clone failed' }
git -C $headRoot checkout --detach $base
if ($LASTEXITCODE -ne 0) { throw 'Head checkout failed' }
[IO.File]::WriteAllBytes(
    (Join-Path $headRoot 'examples/ci/trust-policy.json'),
    [IO.File]::ReadAllBytes((Join-Path $headRoot 'testdata/policies/org-wildcard-stringlike.json'))
)
git -C $headRoot add -- examples/ci/trust-policy.json
if ($LASTEXITCODE -ne 0) { throw 'Staging demo policy failed' }
git -C $headRoot -c user.name='GhostID local demo' `
    -c user.email='demo@example.invalid' commit -m 'demo broad policy'
if ($LASTEXITCODE -ne 0) { throw 'Demo commit failed' }
$head = (& git -C $headRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve demo head' }
$env:GOWORK = 'off'
$env:GOPROXY = 'off'
$env:GOTOOLCHAIN = 'local'
$ghost = Join-Path $trustedBin 'ghostid.exe'
$helper = Join-Path $trustedBin 'ghostid-ci.exe'
Push-Location $baseRoot
try {
    go build -buildvcs=true -o $ghost ./cmd/ghostid
    if ($LASTEXITCODE -ne 0) { throw 'Evaluator build failed' }
    go build -buildvcs=true -o $helper ./cmd/ghostid-ci
    if ($LASTEXITCODE -ne 0) { throw 'Helper build failed' }
} finally { Pop-Location }
& $helper --base-root $baseRoot --head-root $headRoot `
    --base-sha $base --head-sha $head --binary $ghost --out $out
$gateExit = $LASTEXITCODE
if ($gateExit -ne 1) { throw "Expected new violation, got $gateExit" }
Get-Content -LiteralPath (Join-Path $out 'summary.md') -Encoding UTF8
"gate exit=$gateExit"
```

Candidate/report bytes are written by Go; there is no PowerShell JSON redirection
or execution-policy change.

### macOS / Linux

```sh
repo=$(pwd)
base=$(git rev-parse HEAD) || exit "$?"
demo="$repo/bin/ci-demo"
base_root="$demo/base"
head_root="$demo/proposed"
trusted_bin="$demo/trusted-bin"
out="$demo/reports"
[ ! -e "$demo" ] || { printf 'Choose a fresh demo directory\n' >&2; exit 3; }
mkdir -p "$trusted_bin" || exit "$?"
git clone --no-hardlinks --no-checkout "$repo" "$base_root" || exit "$?"
git -C "$base_root" checkout --detach "$base" || exit "$?"
git clone --no-hardlinks --no-checkout "$repo" "$head_root" || exit "$?"
git -C "$head_root" checkout --detach "$base" || exit "$?"
cp "$head_root/testdata/policies/org-wildcard-stringlike.json" \
   "$head_root/examples/ci/trust-policy.json" || exit "$?"
git -C "$head_root" add -- examples/ci/trust-policy.json || exit "$?"
git -C "$head_root" -c user.name='GhostID local demo' \
  -c user.email='demo@example.invalid' commit -m 'demo broad policy' || exit "$?"
head=$(git -C "$head_root" rev-parse HEAD) || exit "$?"
(
  cd "$base_root" || exit "$?"
  export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
  go build -buildvcs=true -o "$trusted_bin/ghostid" ./cmd/ghostid || exit "$?"
  go build -buildvcs=true -o "$trusted_bin/ghostid-ci" ./cmd/ghostid-ci || exit "$?"
) || exit "$?"
if "$trusted_bin/ghostid-ci" \
  --base-root "$base_root" --head-root "$head_root" \
  --base-sha "$base" --head-sha "$head" \
  --binary "$trusted_bin/ghostid" --out "$out"; then
  gate_exit=0
else
  gate_exit=$?
fi
[ "$gate_exit" -eq 1 ] || exit 3
cat "$out/summary.md"
printf 'gate exit=%s\n' "$gate_exit"
```

Use a fresh demo directory and substitute prod-main (exit 0),
org-main-except-experimental (0), stringnotlike (2), or malformed (3) for the
proposed source fixture. Broad-to-broad persistence needs a clean separate base
snapshot whose example policy is already broad: exit 0, persistent 1, after
check violations 1. Integration tests exercise that case with the real CLI.
The Unix commands are provided without claiming execution on a Windows host.

## Verification and limits

Run formatting (empty output), vet, regular/uncached offline suites and native
GhostID/helper builds. Real-CLI tests create clean temporary Git commits and
verify all semantic cases, revision/provenance restrictions, base-control
freezing and fault paths. Original compiled-binary tests remain intact.
Block 15 adds the evaluation corpus, workloads and demo tests, the synthetic
`internal/githubcollect` pipeline, and `internal/release` tests to the existing
`go test ./...` step on Ubuntu and Windows. No workflow, protected control or
CI gate helper changed. Demo tests use Windows PowerShell on Windows and `sh` on
Ubuntu, and run PowerShell 7 subtests where `pwsh` is installed.
Workflow validation uses the official actionlint v1.7.12 binary and published
SHA-256 checksum, stored only in ignored tooling; it is not a module dependency.
Linting and local execution do not establish hosted success.

This gate compares only the fixed [finite inventory](inventories.md),
[approval contract](contracts.md) and [supported policy subset](supported-semantics.md).
It proves no global policy relationship, token issuance, workflow reachability,
attacker control, AWS role assumption or resource access. The
[Terraform adapter](terraform-plans.md) remains independent of this raw-policy
gate; the gate does not provision or collect Terraform plans.

Block 11 adds an independent **Terraform lab verification** job to Code CI.
It acquires checksum-verified Terraform 1.16.5 and a locked AWS 6.68.0 mirror,
then validates, mocks and exercises genuine account-free plans in a network
namespace with loopback only. It has no cloud secrets/profiles, applies or real
plan uploads. See the [lab runbook](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md). This ci.yml
change is a protected control difference and requires a separately reviewed
maintainer exception; the policy gate is not weakened.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
