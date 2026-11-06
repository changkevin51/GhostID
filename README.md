# GhostID
<img width="2172" height="724" alt="image" src="https://github.com/user-attachments/assets/4434ad66-7f05-4c89-9420-0e333c048220" />

GhostID is an offline CLI for GitHub Actions OIDC federation into AWS IAM roles.
It answers one question: **does a role's trust policy admit a supplied identity
outside the set you explicitly approved?**

GitHub Actions can deploy to AWS without stored keys: a workflow presents a
short-lived GitHub identity, and the role's trust policy decides which
identities may become that role. A policy that trusts every repository in an
organization, rather than one repository's `main` branch, can let an
experimental project deploy to production. GhostID finds such a concrete
supplied counterexample and shows the policy conditions responsible.

An identity is the exact tuple `providerArn` + `aud` + `sub`. Your approval
contract lists the identities you intend to allow, independently of the policy.
Approval is exact, case-sensitive and untrimmed, and is an upper bound: an
approved identity that the policy denies is not a violation.

## Status: v0.1.0-rc.1 preview

| Area | State |
|---|---|
| Offline analysis (`eval`, `generate`, `check`, `check-plan`, `diff`) | Implemented; verified by the offline suite and an independent labeled corpus ([evaluation](docs/evaluation.md)) |
| Optional read-only collectors (`ghostid-aws`, `ghostid-github`) | implementation_ready; verified with synthetic account-free fixtures only |
| Live AWS collection, live GitHub collection, controlled OIDC/STS six cases | **Not performed** |
| License | [GNU GPLv3](LICENSE) (`GPL-3.0-only`) |

This is a preview, not a live-verified release. See the
[readiness table](docs/release.md#readiness) for evidence and blockers.

GhostID is licensed under the GNU General Public License version 3 only.
See [LICENSE](LICENSE) for the full terms.

## Who uses it

- **A solo developer** deploying a site or app to AWS from GitHub Actions:
  check that only your repository's `main` branch can assume the deploy role,
  and compare before you change the trust policy.
- **A team** reviewing deployment boundaries: run `check` on deployed policies
  and `check-plan` on Terraform saved plans before merging, and use the CI
  regression gate so new violations fail a pull request.

The [guide](docs/guide.md) covers both workflows with real inputs.

## Five-minute offline quickstart

No AWS account, GitHub token, AWS CLI, Terraform or network access is needed.
Build with Go 1.23 or later, or unpack a release archive and skip the build.

```powershell
# Windows PowerShell 5.1 or PowerShell 7, from the repository root
go build -o bin/ghostid.exe ./cmd/ghostid
powershell -NoProfile -ExecutionPolicy Bypass -File .\examples\playground\demo.ps1
```

```sh
# macOS / Linux
go build -o bin/ghostid ./cmd/ghostid
sh examples/playground/demo.sh
```

The demo generates candidates once, shows a narrow policy with no violation, a
broad policy admitting an unapproved repository, the diff that introduced it,
the Deny correction, and why diff exit 0 can still hide an existing violation.
Edit the JSON files and rerun; see the [playground](examples/playground/README.md).

## How data flows

```text
 declared intent                      observations (optional collectors)
 ---------------                      ----------------------------------
 contract.json  (approved tuples)     ghostid-github -> inventory.json (reviewed)
 inventory.json (repos, contexts) <---'
        |                             ghostid-aws    -> trust-policy.json (reviewed)
        v                             terraform show -json -> plan.json
 ghostid generate  (once)                       |
        |                                       v
        v                             policy file / saved plan
 candidates.json (frozen) ----------> ghostid check | check-plan | diff
                                               |
                                               v
                                      JSON or text report + exit code
```

Collectors never approve identities or evaluate policies. Generation never reads
policies or contracts. The core `ghostid` binary makes no network calls and
needs no credentials. Only the optional collectors make explicitly invoked,
read-only calls: `ghostid-github` sends HTTPS GET requests to the GitHub API,
and `ghostid-aws` runs the external AWS CLI. The developer Terraform lab runs a
locally installed Terraform.

## Commands

| Command | Inputs | Purpose |
|---|---|---|
| `eval` | `--policy`, `--identity` | One identity against one trust policy |
| `generate` | `--inventory` | Candidate identities from explicit repositories/contexts |
| `check` | `--policy --contract --identities --role` | Admitted identities outside the contract |
| `check-plan` | `--plan --resource --contract --identities --role` | Same, for one `aws_iam_role` in a Terraform saved-plan JSON export |
| `diff` | `--before-policy --after-policy --contract --identities --role` | Access and violation changes under fixed intent and candidates |

`check`, `check-plan` and `diff` accept `--format text`. JSON is the default, and
explicit `--format json` is byte-identical. Diagnostics go to stderr.

| Exit | `eval` | `check` / `check-plan` | `diff` | `generate` |
|---|---|---|---|---|
| 0 | Supported decision | No violation among supplied candidates | No new violation | Success |
| 1 | – | Definite violation | Definite new violation | – |
| 2 | Indeterminate | Indeterminate rows; known violations kept | Indeterminate transition | – |
| 3 | Error | Usage, input, selection or binding error | Error | Usage, input, cap or output error |

Input formats: [contracts and candidates](docs/contracts.md),
[inventories](docs/inventories.md), [saved plans](docs/terraform-plans.md),
[diff](docs/diff.md), [text reports](docs/reporting.md).

## What a result means

- **Violation** (exit 1): a concrete supplied identity the policy admits and the
  contract does not approve. It is static evidence, unverified against AWS.
- **No violation** (exit 0): none among the supplied candidates. Candidates are
  a finite search space; this is not proof that no other identity is admitted.
- **Indeterminate** (exit 2): the policy uses something outside the
  [supported subset](docs/supported-semantics.md). It is neither safe nor unsafe.
- **Diff exit 0** means no *new* violation. Persistent violations stay in the
  report; use `check` to judge the current policy.

## Trust and evidence boundaries

- A clean check covers only the supplied candidates; it is not an exhaustive proof.
- The `--role` label does not authenticate which deployed role a raw policy belongs to.
- Collected metadata is not approval; the contract must come from you.
- A branch, environment or pinned workflow file existing does not prove a workflow
  can obtain a token for it.
- Policy admission does not prove token issuance, attacker control, successful role
  assumption or resource access.
- Collection completeness, operator declarations, artifact hashes and live
  verification establish different things. SHA-256 values show local
  consistency, not authenticity.
- GhostID is not a general AWS scanner or a comprehensive security product.

## Tools per workflow

| Workflow | Needs |
|---|---|
| Core commands and the demo | The `ghostid` binary only |
| Building from source | Go 1.23 or later |
| `ghostid-aws` collection | AWS CLI 2.37.12 and an existing named profile ([protocol](docs/aws-collection.md)) |
| `ghostid-github` collection | A token with read access to selected repositories ([protocol](docs/github-collection.md)) |
| Terraform lab | Terraform 1.16.5 and a provider mirror ([lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md)) |
| Controlled OIDC/STS lab | AWS sandbox, GitHub repositories, separate authorization ([lab](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/README.md)) |
| CI gate | GitHub Actions; see [CI](docs/ci.md) |

`ghostid-ci`, `ghostid-lab` and `ghostid-probe` are developer tools built from
source; they are not part of the release archives.

## Development

```sh
gofmt -l .
go vet ./...
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...

# Recorded evaluation (fresh absolute output directory)
GHOSTID_EVALUATION_OUT=/abs/fresh/dir go test -count=1 -run '^(TestCorpus|TestWorkloads)$' ./internal/evaluation
GHOSTID_EVALUATION_OUT=/abs/fresh/dir go test -count=1 -run '^TestSyntheticPipeline$' ./internal/githubcollect

# Performance baseline and matcher fuzzing
go test -run '^$' -bench . -benchmem -count 6 ./internal/evaluation
go test -run '^$' -fuzz=FuzzLike -fuzztime=10s ./internal/policy
```

Packaging a local release candidate is described in [docs/release.md](docs/release.md).

## Documentation

| Document | Contents |
|---|---|
| [guide](docs/guide.md) | Personal and team workflows, real inputs, CI rollout, troubleshooting |
| [supported semantics](docs/supported-semantics.md) | Policy subset, classification, `eval` examples |
| [contracts](docs/contracts.md), [inventories](docs/inventories.md) | Input schemas and exact matching |
| [reporting](docs/reporting.md), [diff](docs/diff.md), [saved plans](docs/terraform-plans.md) | Output, comparison and plan rules |
| [CI](docs/ci.md) | Code CI and policy regression gate |
| [AWS collection](docs/aws-collection.md), [GitHub collection](docs/github-collection.md) | Optional read-only collectors |
| [Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md), [OIDC lab](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/README.md), [live verification](docs/live-verification.md) | Developer labs and live protocol |
| [evaluation](docs/evaluation.md), [release](docs/release.md) | Evidence, performance, packaging, readiness |
