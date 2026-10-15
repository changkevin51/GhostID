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

Recorded at revision `1eda5ad535e93f51afbdf02d7337209fd8eb79ea` with a clean
tree. Host: Windows, amd64, 13th Gen Intel Core i7-13700H (20 logical CPUs),
Go 1.27.0. Six samples per benchmark; median is the mean of the two middle
samples. Raw output SHA-256:
`0f3397ae9eb8e7a81c56c4238117237d0d4e39c6e28131a3b5a8c0181b300ea6`.

| Benchmark | ns/op min | ns/op median | ns/op max | B/op median | allocs/op median |
|---|---|---|---|---|---|
| Generate/small | 18.9 µs | 19.8 µs | 21.2 µs | 16,872 | 398 |
| Generate/medium | 1.26 ms | 1.34 ms | 1.68 ms | 1,217,624 | 26,090 |
| Generate/large | 7.73 ms | 7.97 ms | 10.27 ms | 6,726,586 | 127,756 |
| GenerateOverCap | 6.05 ms | 6.40 ms | 7.32 ms | 4,834,089 | 117,736.5 |
| Check/small | 11.2 µs | 11.8 µs | 12.8 µs | 17,248 | 63 |
| Check/medium | 1.57 ms | 1.64 ms | 1.68 ms | 1,779,330 | 6,010 |
| Check/large | 7.91 ms | 8.10 ms | 8.90 ms | 19,106,794 | 69,917 |
| Diff/small | 19.2 µs | 20.2 µs | 22.6 µs | 44,416 | 157 |
| Diff/medium | 1.81 ms | 1.85 ms | 2.01 ms | 4,410,307 | 14,991 |
| Diff/large | 20.24 ms | 21.47 ms | 22.70 ms | 48,546,620.5 | 160,003 |
| CheckJSON/small | 36.2 µs | 38.9 µs | 43.3 µs | 32,490.5 | 6 |
| CheckJSON/medium | 3.07 ms | 3.22 ms | 3.37 ms | 3,071,222 | 7 |
| CheckJSON/large | 31.64 ms | 32.96 ms | 33.75 ms | 31,656,651 | 9 |
| CheckText/small | 17.6 µs | 18.4 µs | 21.2 µs | 16,392 | 203 |
| CheckText/medium | 1.28 ms | 1.32 ms | 1.47 ms | 1,214,976.5 | 14,756 |
| CheckText/large | 13.30 ms | 14.20 ms | 16.30 ms | 15,868,522 | 141,756.5 |
| CLI/generate/small | 60.06 ms | 62.04 ms | 62.63 ms | 44,173 | 300 |
| CLI/generate/medium | 64.34 ms | 65.85 ms | 68.06 ms | 560,434 | 306 |
| CLI/generate/large | 81.67 ms | 82.98 ms | 85.54 ms | 4,231,771 | 310.5 |
| CLI/check-json/small | 62.49 ms | 63.05 ms | 63.33 ms | 69,443 | 303 |
| CLI/check-json/medium | 73.11 ms | 74.38 ms | 79.75 ms | 4,232,463.5 | 312 |
| CLI/check-json/large | 155.75 ms | 160.34 ms | 160.99 ms | 33,594,488.5 | 317 |
| CLI/check-text/small | 62.05 ms | 63.02 ms | 67.09 ms | 53,086.5 | 302 |
| CLI/check-text/medium | 65.98 ms | 67.71 ms | 69.72 ms | 1,085,817.5 | 309 |
| CLI/check-text/large | 109.15 ms | 112.01 ms | 121.95 ms | 8,427,400.5 | 314 |
| CLI/diff-json/small | 63.14 ms | 63.87 ms | 68.77 ms | 167,834 | 304 |
| CLI/diff-json/medium | 89.68 ms | 93.23 ms | 100.13 ms | 8,427,368 | 313 |
| CLI/diff-json/large | 333.76 ms | 345.19 ms | 355.00 ms | 134,260,762 | 321.5 |

CLI B/op and allocs/op are measured in the benchmark process, which only
starts the child and reads its pipe; they do not describe the child's memory.
The roughly 60 ms floor of the small CLI runs is process creation, file I/O and
piping on this host; the in-process equivalents take microseconds. No
optimization was needed for these workloads, and no numbers are extrapolated
beyond them.

Workload input SHA-256 values (from `workloads/workloads.json`):

| Workload | Inventory | Candidates |
|---|---|---|
| small | `4778278b16eb5a89bd82c6c987273d4f9983c44ece728c695a0c0afd95dc902a` | `ccea473f614a3ccf5a0b791e99d18b94a0dae841abbc4e2f18ffe34f8fe0478c` |
| medium | `e6433536ca032a9f90134a79736941625622be827c1de825acb87b24af777494` | `33908c71db97309f53fd1a4e6a2eca0dcbd396c8122be48134eb39f4a89699cf` |
| large | `83746616939ec85d1e1c48674247d0b088bd90fc03e863ab15957b7e15b15ebc` | `5ac64501580cdc93506f89baf346d420f8d527720d11b311501b3e1e353aed72` |
| over-cap | `ce8fac9a9ac1d7fee49c1ed9742d576c6a5d31672cdfd13c4c000af9884cb494` | rejected, none |

## Recorded run

Revision `1eda5ad535e93f51afbdf02d7337209fd8eb79ea`, clean before and after
(`git status --porcelain` empty), Windows amd64, Go 1.27.0.

| Evidence | Result |
|---|---|
| Corpus (`TestCorpus`) | **pass**: 69 cases, 69 matched, 0 mismatched, 0 blocked; 188 invocations. Expected exits 27 × 0, 18 × 1, 11 × 2, 12 × 3, 1 expected block |
| Corpus binary | SHA-256 `d8941a8ba306d10072f1228651ee8bf8c27acf755b978b332e019e1975eaa2a2`, `vcs.revision` as above, `vcs.modified=false` |
| Oracle | `cases.json`, 80,446 bytes, SHA-256 `927eeacd4ad3af070e56f1db431aff37a27714a87d402cc7753b91fa5f73ee1e`; 53 consumed input files hashed in `corpus/summary.json` |
| Workloads (`TestWorkloads`) | **pass**; dimension-derived counts matched, CLI generation equal to the in-process encoding |
| Pipeline (`TestSyntheticPipeline`) | **pass**: complete-legacy, complete-immutable, operator-declared, custom-subject, binding-drift, aws-negatives |
| Summary files | `corpus/summary.json` `c1a155fa4232b2c1cef14c38ebd3edb248cc77f9dabb5ea64473d779e9265269`, `pipeline/summary.json` `4c4859a692f2f40efb80d27c22d1db84d4b93af77dfc3d2c740c61ebd588a8d7`, `workloads/workloads.json` `a30bd3eb259ed25303671fe992c7120af84efe7f392ee9f0e644d63c7ab5e48f` |

Supporting verification of the same tree, run immediately before it was
committed:

| Check | Result |
|---|---|
| `gofmt -l .`, `go vet ./...`, `GOOS=linux GOARCH=amd64 go vet ./...` | Clean |
| `GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...` | All 20 packages pass (201 s; `internal/cigate` about 195 s) |
| Native build and `linux/amd64`, `darwin/arm64` cross builds of `./...` | Pass; cross builds imply no native run |
| `FuzzLike`, 10 s | Pass, no new corpus entries |
| Opt-in `internal/lab` and `cmd/ghostid-lab` with real Terraform | Pass (genuine account-free saved plans) |
| Terraform lab format, init/validate, model test (29) and plan-only mocked cloud test (6) | Pass, using the local provider mirror |
| `internal/awscollect` `TestInstalledCLIProtocol` with the installed AWS CLI | Pass (synthetic loopback endpoint) |
| `internal/labprobe` with installed Terraform and AWS CLI | Pass, including `TestAWSCLIProtocol` and `TestTerraformRenderIntegration` |
| `demo.sh --verify` under Git Bash `sh` | Exit 0 (MSYS on Windows; not Linux evidence) |

Tool integrity before the opt-in tests: the Terraform 1.16.5 windows_amd64 zip
matched its pin `01700102b7291f95c0ab61394b55bfd5f57a12ac65632c2c1958691c8cf438ef`
(`terraform.exe` `23d7e340d2113729932c1ed9e658af736fe9f9332b6b548508e23741b4376c58`);
the AWS CLI 2.37.12 installer matched its pin
`6bfcfaf5e2f630a4c6ea1abc78d3cd036abaff061da754383e63ddf66d402aa6`
(`aws.exe` `87531320c28b6c2058339b09a7286afafb3da6a78dc69282c1054936b6b84b2e`).
These local runs had no network-namespace isolation (hosted CI has it); they
rely on the existing loopback guard and dummy settings. No AWS profile or
credentials were set.

Skipped in the regular suite, with reasons:

- Two `FuzzLike` seeds skipped by the fuzz reference itself (input over its
  32-byte bound or non-ASCII).
- Four opt-in tests without their opt-in variables; each was then run
  separately as listed above.
- `TestPlaygroundDemos` `repo/pwsh` and `archive/pwsh`: PowerShell 7 is not
  installed locally. These are not run, not passed.

### Independent Linux review

Clean revision `56328363e5a9258df25a1b45a588f273598ad207` was reviewed with Go
1.27.2 on Linux amd64:

- Formatting and vet passed, and all 20 packages passed their tests.
- The 69-case corpus matched all expected outcomes across 188 invocations.
  Its oracle SHA-256 matched the recorded Windows run above.
- All six synthetic collector pipeline scenarios passed, as did workload
  correctness and the source/archive-layout `sh` demos.
- Release packaging built all nine binaries with the exact revision and
  `vcs.modified=false`. Archive checksums matched. The extracted Linux archive
  passed its seven smoke steps and the full `demo.sh --verify` walkthrough.
- Windows and macOS binaries were cross-compiled in this review. PowerShell 7
  was unavailable; optional installed-tool tests and performance benchmarks
  were not rerun. No live collection or OIDC/STS checks were performed.

Hosted evidence must be checked for the final revision. Code CI runs on pull
requests targeting `main`, pushes to `main`, or manual dispatch; a feature
branch push alone does not start it.

## Limitations

- Accuracy is established only for this labeled corpus and the supported
  subset. Inputs outside the subset are indeterminate by design.
- Synthetic fixtures model documented API and CLI behavior; they are not
  captures of real services.
- Native evidence is local Windows. Hosted Ubuntu and Windows runs of this
  block happen only after the branch is pushed; macOS is not natively tested.
