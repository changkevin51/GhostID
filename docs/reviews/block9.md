# Historical GhostID review through Block 9

This archived review concerns only the Block 9 commit below. Its verification
results describe that reviewed snapshot. Current editable demonstrations live in
[examples/playground](../../examples/playground/README.md).

Reviewed October 13, 2026.

Commit: [09565b8 — implemented block 9](https://github.com/changkevin51/GhostID/commit/09565b8df7e95b3ac96671dfe0878089f8c988cc).

## Verdict

No blocking correctness issue was found in the reviewed implementation. The offline CLI is in good shape for its current supported subset, and Block 9 is ready for the next milestone.

All 114 source files were fetched at the pinned commit and verified against Git blob hashes. The review covered the changes since Block 7, including the new Terraform adapter and regression comparison, and inspected their integration with the existing parser, evaluator, checker and text renderer.

No remote repository changes were made. Temporary mutations occurred only in the disposable local review copy.

## Verification

| Check | Result |
|---|---|
| gofmt -l . | Passed; no files listed |
| go vet ./... | Passed |
| Full uncached offline suite | Passed |
| Named test/subtest pass events | 1,210 |
| Terminal test/subtest cases, excluding parent entries | 1,158 |
| Independent CLI invocations | 274 passed |
| Independently generated exact-policy pairs | 60 |
| Linux CLI build | Passed |
| Windows amd64 cross-compilation | Passed |
| Focused semantic mutations | All six caught |
| Final source integrity and full suite | Passed after restoration |

Tests used Go 1.27.2 on Linux, with GOPROXY=off and GOTOOLCHAIN=local. Review-specific build flags disabled unrelated workspace VCS stamping and limited compiler parallelism.

Statement coverage was 90.3% overall. This includes validation branches and excludes much subprocess execution from CLI coverage instrumentation. Outcome assertions and mutation checks are stronger evidence here than coverage alone.

A final integrity check caught a remaining deliberate selection mutation in the local copy. It was restored directly from the verified commit manifest; all 114 source hashes then matched and the full suite passed again. That failure was caused by the review mutation, not by the committed implementation.

## Regression outcomes

The same six-row candidate array, production-main approval contract and role declaration were reused.

| Comparison | Access change | Violation change | Exit |
|---|---|---|---:|
| Exact production main -> organization main wildcard | One added | One new | 1 |
| Organization main wildcard -> explicit experimental Deny | One removed | One resolved | 0 |
| Broad policy -> same broad policy | None | One persistent | 0 |
| Narrow policy -> same narrow policy | None | None | 0 |

The broad-to-broad comparison retained the after-policy violation and explicitly displayed it in text. Its exit 0 is correct under the documented regression-only contract: no NEW violation was introduced. A direct check of that broad policy still returns a violation.

A Unicode-boundary comparison returned exit 2 while retaining one definite new violation and one indeterminate transition. An unsupported before policy with a supported violating after policy retained the after violation without falsely labeling it new or persistent.

## Independent checks

An independent literal-set oracle generated 60 before/after exact-policy pairs with Allow/Deny combinations, fixed approval sets, different providers and audiences, Unicode/control-character values, and repeated candidate occurrences.

For each pair, the actual CLI's transition rows, approval membership, both side counts, overall regression verdict and exit code were checked against the oracle. Text output matched the verdict and did not emit raw ANSI control sequences.

The same known after policies were wrapped in synthetic Terraform plans with:
- The selected role at a later array position.
- A separate deposed record.
- Unrelated unknown attributes.
- A deliberately different before policy.
- Known or unknown final ARN.
- Unknown policy markers overriding placeholder policy strings.
- A later duplicate current target.
- An errored plan retaining usable findings.

Known after policies yielded the expected checker results. Unknown policies had check=null and exit 2. Duplicate current targets were errors with empty stdout. Unknown ARNs permitted declared_role_only when policy data was usable. Errored plans retained selected-policy findings while returning exit 2.

## Mutation checks

| Deliberate bug | Caught by |
|---|---|
| Persistent violations called new | Transition-table and persistent-violation tests |
| Unknown outcomes treated as supported | Indeterminate-transition tests |
| Duplicate candidate rows dropped | Duplicate-occurrence tests |
| Terraform before policy used instead of after | After-only tests |
| Policy unknown marker ignored | Unknown-policy tests |
| First resource selected instead of exact requested address | Exact-selection tests |

These were semantic assertion failures rather than compilation failures. All production source was restored to the pinned commit.

## Architecture assessment

The implementations preserve the intended responsibilities:
- CLI handlers load user-supplied file paths and orchestrate operations.
- Shared strict decoding validates inputs.
- The policy evaluator retains the supported IAM semantics.
- Approval checking compares complete identity tuples.
- Diff uses the same checker on both policies with fixed intent/candidates.
- Terraform extraction uses the selected current resource's proposed after values.
- Text rendering consumes recorded evidence and parsed literal values.

There is no fixture-specific repository, branch or finding logic in production commands. The fixture names in documentation are examples. Production code does not invoke Terraform, cloud SDKs or authentication workflows.

## How to try arbitrary cases

Use the editable files and runner in [the playground](../../examples/playground/README.md) for current commands.

The three inputs serve different purposes:
1. A policy describes actual trust rules.
2. A contract describes intended approved identities for the declared role.
3. An inventory describes candidate contexts to probe; generate converts it into the existing identity array.

Edit the files and rerun the built executable. Rebuilding is unnecessary for JSON changes. The runner accepts your own Inventory, Contract, Policy, BeforePolicy, AfterPolicy, Plan and Resource parameters.

The package's narrow policy, broad policy, Deny correction, diff and synthetic-plan CLI outcomes were checked independently. The PowerShell wrapper was inspected but not executed on a Windows host.

## AWS and current limits

No AWS signup, access key, AWS CLI, Terraform installation or cloud connection is needed for the current offline CLI. Synthetic ARN strings are locally compared input values.

Analyzing a real policy JSON or a supplied Terraform JSON export also needs no AWS login. Creating an AWS-backed Terraform plan may separately require provider credentials and cloud reads; exporting an existing saved plan is a Terraform user step.

An AWS account or authorized access to an existing account is needed for the later real-provider/role setup and GitHub Actions OIDC role-assumption verification. Relevant official references:
- [AWS IAM OIDC providers](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
- [Terraform show JSON exports](https://developer.hashicorp.com/terraform/cli/commands/show)

The project's Terraform fixtures and the playground plan are synthetic. The review does not establish interoperability across real Terraform/provider versions or actual AWS-issued sessions. Those remain meaningful later validation work.

Clean results are limited to the supplied candidate set. Automatic account/repository discovery and live verification remain later project stages.
