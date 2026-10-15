# Evaluation

This document records how GhostID v0.1.0-rc.1 was evaluated, what the evidence
establishes, and what it does not. All evidence is offline and synthetic. No
live AWS collection, live GitHub collection or controlled OIDC/STS case has
been performed; see the [readiness table](release.md#readiness).

## What is claimed

Within the [supported semantics](supported-semantics.md), GhostID's five
commands produce the documented decisions, statuses, counts, evidence pointers
and exit codes for a labeled, independently specified corpus, and the optional
collectors' synthetic outputs flow through the documented review gate into the
unchanged checker.

Not claimed:

- any global detection rate, false-positive rate or exhaustive identity coverage;
- that a clean result covers identities outside the supplied candidates;
- that policy admission implies token issuance, role assumption, attacker
  control or resource access;
- that collector exit 0 means a policy is safe;
- performance at enterprise scale; the baseline below covers only the stated
  workloads on one host.

Test counts and coverage are supporting evidence only.

## Independent corpus (`internal/evaluation`)

### Oracle rules

The oracle is `internal/evaluation/testdata/cases.json`, strict-decoded with
unknown fields rejected.

- Every expected value is derived by hand from the input files and from
  [supported semantics](supported-semantics.md), [contracts](contracts.md),
  [inventories](inventories.md), [diff](diff.md) and
  [saved plans](terraform-plans.md). None is copied from GhostID output.
- Inventory, contract and policy are authored independently. No contract
  approves whatever the policy admits.
- There is no update or golden-regeneration mode. An expectation changes only
  with a written justification from the documents, never to match output.
- English reason text is never asserted.
- New corpus inputs live in `internal/evaluation/testdata/corpus/` and are
  pinned to LF by `.gitattributes`. Most inputs reuse `testdata/` and
  `examples/playground/`.

Before any GhostID output is observed, the runner validates the oracle itself:
unique ids, known commands, existing repo-relative inputs, generated
references that point to earlier generate cases, and count partitions (for
example `checked` equals the sum of the other four check counts, and every
diff row's transitions tally to the ten diff counts).

### Matrix

69 cases. Expected exits: 27 × 0, 18 × 1, 11 × 2, 12 × 3, plus one case that
must be blocked by a failed upstream generation.

| Group | Cases | Covers |
|---|---|---|
| G generation | 9 | Source order, deduplication retaining the first occurrence, legacy and immutable subjects, branch/tag/environment/PR contexts, `:` escaping in environment names, Unicode kept as-is, exactly 10,000 rows accepted, 10,100 rejected with the inventory pointer, an invalid later context, and a dependent check that must never run |
| M minimal table | 7 | Two repositories: narrow (exit 0), broad (exit 1, `/Statement/0`), Deny-corrected (exit 0, `/Statement/1`), and diffs narrow→broad (1), broad→corrected (0), broad→broad (0 with 1 persistent violation), narrow→narrow (0) |
| X larger fixture | 5 | Six contexts under the same policies, all-indeterminate `StringNotLike`, diff narrow→broad |
| S semantics | 13 | Ten hand-written candidates: wrong provider, audience and case; OR alternatives; multiple Allows; statement-local AND; broad wildcard; Deny precedence in both orders; Deny-only; approved-but-denied; normalized singleton arrays; literal contract wildcards; `eval` explicit Deny |
| U unsupported, mixed, Unicode | 6 | Known violations retained beside indeterminate rows, exact Unicode literals supported, Unicode wildcard indeterminate, unsupported Allow or Deny beside matching statements |
| E malformed | 7 | Malformed policy, invalid later statement, candidate and contract entry, role mismatch, missing `sub`, malformed diff after-policy |
| T `check-plan` | 15 | Selected resource and policy pointers, `planned_arn_matched`, `declared_role_only`, unknown and sensitive values, errored plans retaining violations, unsupported policy, multiple resources, deposed objects, module addresses, ARN mismatch, malformed policy, missing address |
| P playground | 7 | The editable demo inputs (their generation is `G9`): narrow, broad, corrected, three diffs and the synthetic plan |

### Runner (`TestCorpus`)

- `TestMain` builds `ghostid` fresh into a temporary directory and records its
  SHA-256 and `debug/buildinfo` facts, so no stale binary is used.
- Each run stages every referenced input into a fresh workspace at the same
  repo-relative path and runs commands there with repo-relative arguments.
  Nothing is written into the source tree.
- Processes run without a shell, with separate stdout and stderr.
- Generate cases require exit 0, empty stderr and a strictly decodable array.
  Generation runs twice and must be byte-identical; only then are the exact
  bytes saved for dependents. Any deviation blocks every dependent case and
  fails the test.
- `check`, `diff` and `check-plan` run three times: default, `--format json`
  and `--format text`. Default and explicit JSON must be byte-identical. JSON is
  compared field by field against the oracle. Text must have the same exit,
  empty stderr, printable ASCII plus LF only, and must agree with JSON on the
  documented structural lines (header, `status:`, counts, per-candidate
  prefixes and the final overall status).
- Error cases require exit 3, empty stdout and a nonempty diagnostic; where the
  oracle names an input pointer, only that pointer is asserted in stderr.
- The test fails only on a mismatch, an unexpected block or a harness error. An
  observed exit 1, 2 or 3 that the oracle expects is a correct classification.
  An expected indeterminate is not a safety result.

### Not run

| Item | Reason |
|---|---|
| Genuine Terraform saved plan | Needs Terraform 1.16.5 and a provider mirror; covered by the opt-in `internal/lab` `TestTerraformIntegration` |
| Real captures | No live AWS or GitHub capture exists |

### Running it

PowerShell:

```powershell
$out = Join-Path ([IO.Path]::GetTempPath()) ('ghostid-eval-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $out | Out-Null
$env:GHOSTID_EVALUATION_OUT = $out
$env:GOPROXY = 'off'; $env:GOTOOLCHAIN = 'local'
go test -count=1 -run '^(TestCorpus|TestWorkloads)$' ./internal/evaluation
go test -count=1 -run '^TestSyntheticPipeline$' ./internal/githubcollect
Remove-Item Env:GHOSTID_EVALUATION_OUT
```

macOS / Linux:

```sh
out=$(mktemp -d)
export GOPROXY=off GOTOOLCHAIN=local
GHOSTID_EVALUATION_OUT="$out" go test -count=1 -run '^(TestCorpus|TestWorkloads)$' ./internal/evaluation
GHOSTID_EVALUATION_OUT="$out" go test -count=1 -run '^TestSyntheticPipeline$' ./internal/githubcollect
```

`GHOSTID_EVALUATION_OUT` must be an existing absolute directory. Each test
creates a fresh leaf and fails if it already exists:

- `corpus/summary.json`, `corpus/results.md` and `corpus/evidence/<case>/`
  (stdout JSON and text, stderr);
- `workloads/workloads.json` (dimensions and SHA-256 of every generated input);
- `pipeline/summary.json` plus per-scenario bundles, candidates and reports.

Without the variable, the same tests run in the normal suite and write nothing.

Input hashes describe the bytes consumed from the checkout. Reused non-Go
fixtures can change under Windows `core.autocrlf`, so the reproduction key is
the commit plus a clean tree.

## Synthetic collector-to-checker pipeline

`internal/githubcollect` `TestSyntheticPipeline` chains collection, generation
and analysis.

### Verification boundary

- **GitHub:** the injected collector code (`runWith`) with the existing
  synthetic transport, in-process. The standalone `ghostid-github` is not run
  against any service; by design it has no fake-service override.
- **AWS:** the compiled `ghostid-aws`, driving the synthetic external CLI
  `internal/awscollect/testdata/cli.go` through `--aws`.
- **Analysis:** the compiled core `ghostid`.
- Every fixture is synthetic. No production endpoint, TLS or token control was
  changed.

### Review gate

The test applies the review procedure from [GitHub collection](github-collection.md)
and [AWS collection](aws-collection.md) before any core command:

- GitHub: strict-decoded `collection.json`, `analysis_performed=false`,
  consistent status and exit; full use needs `complete`, readiness `full`,
  `inventory.json` and a matching SHA-256. `inventory.partial.json` is used
  only when explicitly requested and is labeled partial scope. Qualifications
  and subject-mode sources are surfaced.
- AWS: `analysis_performed=false`, declared account equal to the observed
  account before and after, `selection.role_arns` equal to the one requested
  role, exactly one collected role entry, the expected policy path and a
  matching SHA-256.

Any gate failure means no core command runs.

### Scenarios

| Scenario | Expected and observed |
|---|---|
| Complete, legacy and immutable | GitHub exit 0, generate once (2 rows, byte-identical on repeat); AWS-collected narrow/broad/corrected policies; check 0/1/0 and diffs 1/0/0 with the same candidate bytes for every call |
| Operator-declared mode | Complete; production `operator_declared`, experimental `api_verified`; the qualification is surfaced and the analysis is labeled as relying on it |
| Custom subject | Exit 2, partial readiness, no `inventory.json`; the full gate refuses it. Knowing partial use gives broad check exit 0, recorded as partial scope and not a clean conclusion |
| Binding drift | Exit 3 error bundle; production excluded; partial use still reports the definite experimental violation |
| AWS negatives | Provider AccessDenied (exit 2) refused by the strict gate, while the retained policy bytes equal the complete run's; wrong caller account (exit 3) refused; edited artifact refused on hash; wrong requested role refused; complete collection of `StringNotLike` content stays indeterminate in check (exit 2) |

Every scenario scans every bundle file and child output for the synthetic
token, a secret sentinel and the profile name. Repeated AWS collection must
give an equal stable projection (status, selection, role ARN and status,
policy file and SHA-256, provider status) while retaining capture times.

### Requirement map

| Requirement | Evidence |
|---|---|
| Missing permission | GitHub `TestPartialAndError`; AWS-negatives scenario |
| Pagination | GitHub `TestPagination`, `TestPageAndTotalFailures`; AWS `TestPagination`, `TestEnumerationFailures` |
| Drift | GitHub `TestDriftAndBinding`; AWS `TestDriftRetryAndPreservation`; binding-drift scenario |
| Subject modes | `TestOIDC`; operator-declared and custom-subject scenarios |
| Wrong account | `TestAccountAndResourceBinding`, `cmd/ghostid-aws` `TestCollectorExits`; AWS-negatives scenario |
| Secrets | `TestSecretReflection`; every scenario's scan |
| Unsupported preservation | `cmd/ghostid-aws` `TestIncompleteAndUnsupportedConsumption`; AWS-negatives scenario |
| Repeatability | GitHub and AWS `TestRepeatedCollection`, `cmd/ghostid` `TestRepeatedRunsIdentical`; stable projection in the complete scenario |

## Demo verification

`internal/evaluation` `TestPlaygroundDemos` copies the playground into a source-checkout
layout (`bin/ghostid`) and an unpacked-archive layout (`ghostid` at the root)
and runs the walkthrough with `-Verify`/`--verify`. On Windows it runs Windows
PowerShell and, when installed, PowerShell 7; elsewhere it runs `sh` and, when
installed, PowerShell 7. The written `candidates.json` must equal direct
`generate` output with no BOM. Removing `research-app` from a copied inventory
must make `-Verify` exit 1 while the plain walkthrough still exits 0. Skipped
shells are reported as not run.

## Performance baseline

### Workloads

Deterministic builders in `internal/evaluation/bench_test.go`. Half the
repositories use legacy subjects and half immutable; every repository has one
`main` branch and one pull request, and the remaining contexts rotate through
branch, tag and environment.

| Name | Audiences × repositories × contexts | Rows | Notes |
|---|---|---|---|
| small | 1 × 2 × 5 | 10 | |
| medium | 1 × 20 × 50 | 1,000 | |
| large | 2 × 50 × 100 | 10,000 | Exactly the generation cap, all distinct |
| over-cap | large plus one context on the last repository | 10,002 | Must be rejected |

The contract approves only `repo-000` `main` for `sts.amazonaws.com`. Policies:
narrow (exact `repo-000` `main`), broad (`repo:bench-org*:ref:refs/heads/main`
with audience `sts.amazonaws.com`, spanning both subject formats) and corrected
(broad plus an exact Deny for `repo-001` `main`). Expected counts follow from
the dimensions alone; for example the large broad check has 1 approved, 49
violations and 9,950 not admitted rows. `TestWorkloads` asserts these counts in
the normal suite and confirms the CLI generates the same bytes as the
in-process encoder.

### Method

```sh
go test -run '^$' -bench . -benchmem -count 6 ./internal/evaluation
```

- In-process, pure: `BenchmarkGenerate` (parse and generate), `BenchmarkGenerateOverCap`
  (rejection cost), `BenchmarkCheck` (broad policy) and `BenchmarkDiff`
  (broad → corrected) on pre-parsed inputs.
- In-process, rendering: `BenchmarkCheckJSON` (encoder configured like the CLI)
  and `BenchmarkCheckText` (`report.CheckText`).
- End to end: `BenchmarkCLI` runs the compiled binary, including process
  startup, file I/O, parsing, evaluation, rendering and the stdout pipe.

There are no CI thresholds and no extrapolation beyond these workloads.

### Results

_Recorded in the results commit from a clean revision; see below._

## Recorded run

_Recorded in the results commit from a clean revision._

## Limitations

- Accuracy is established only for this labeled corpus and the supported
  subset. Inputs outside the subset are indeterminate by design.
- Synthetic fixtures model documented API and CLI behavior; they are not
  captures of real services.
- Native evidence is local Windows. Hosted Ubuntu and Windows runs of this
  block happen only after the branch is pushed; macOS is not natively tested.
