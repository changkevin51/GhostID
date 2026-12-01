# GhostID

![GhostID — GitHub Actions OIDC and AWS trust policy analysis](assets/ghostid-banner.jpg)

[![Code CI on main](https://github.com/changkevin51/GhostID/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/changkevin51/GhostID/actions/workflows/ci.yml)
[![License GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)
[![Project status: preview](https://img.shields.io/badge/status-preview-orange)](docs/release.md#readiness)

**Find GitHub Actions identities that an AWS IAM role trusts beyond your approval list.**

GhostID is an offline CLI for reviewing GitHub Actions OIDC trust policies.
For each unapproved identity admitted by a policy, it reports the exact
identity and the matching policy statements and conditions.

[Quickstart](#quickstart) · [Commands](#commands) · [Documentation](#documentation) · [Releases](https://github.com/changkevin51/GhostID/releases)

## What GhostID checks

- **Trust policy review.** Check an IAM trust policy or a Terraform saved
  plan against an independent approval contract and a supplied candidate set.
- **Policy regressions.** Compare before and after policies with the same
  contract and candidates. The GitHub Actions gate can fail a pull request
  when it introduces a new violation.
- **Traceable findings.** Inspect the admitted identity, matching Allow
  statements and condition-level evidence in text or JSON.

## Quickstart

Run the offline playground from the repository root. It uses synthetic inputs
and needs no AWS account, GitHub token, AWS CLI or Terraform.

Build with Go 1.23 or later using the commands below. To use a
[release archive](https://github.com/changkevin51/GhostID/releases), choose
Windows x64, Linux x64 or macOS Apple silicon, compare its SHA-256 with the
value in `SHA256SUMS`, then run only the demo command from the extracted folder.

```powershell
# Windows PowerShell 5.1 or PowerShell 7, from the repository root
go build -o bin/ghostid.exe ./cmd/ghostid
powershell -NoProfile -ExecutionPolicy Bypass -File .\examples\playground\demo.ps1 -Verify
```

```sh
# macOS / Linux
go build -o bin/ghostid ./cmd/ghostid
sh examples/playground/demo.sh --verify
```

The broad policy admits an unapproved repository's `main` branch. Here is an
excerpt from the demo report.

```text
status: violations_found
counts: checked=3 approved_access=1 violations=1 not_admitted=1 indeterminate=0
…
candidate "/2": status=violation approved=false decision=matches_trust resolution=allow_match
  …
  sub: "repo:demo-org/research-app:ref:refs/heads/main"
  …
  allowed_by: policy "/Statement/0"
```

The demo also shows the narrow policy, the change that introduced the violation,
and the explicit Deny that resolves it. Details and editable inputs are in the
[playground guide](examples/playground/README.md).

## Analyze your own policy

1. Write a [contract](docs/contracts.md) listing approved identities as exact
   `providerArn`, `aud` and `sub` tuples.
2. Supply candidates directly or use `ghostid generate` with an explicit
   [inventory](docs/inventories.md). For a diff, reuse the same candidate file
   and contract on both sides.
3. Run `check` on a trust policy, `check-plan` on a Terraform saved-plan JSON
   export, or `diff` on a proposed policy change. The
   [usage guide](docs/guide.md) has copyable examples.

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

## Scope and validation

GhostID evaluates the [supported trust policy subset](docs/supported-semantics.md)
against the candidates you supply. A finding describes static policy admission.
Token issuance, role assumption and AWS resource access require separate
verification. A `diff` exit of 0 means no **new** violation was found. Use
`check` to see current violations within the supplied candidate set.

The core CLI has an offline test suite and an independent 69-case evaluation
corpus. The optional read-only AWS and GitHub collectors have been tested with
synthetic inputs. Live collector tests and the controlled OIDC/STS lab are
still pending. See the [evaluation](docs/evaluation.md) and
[release readiness](docs/release.md#readiness) for details.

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

See [release packaging](docs/release.md) for the build process and checksums.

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

## License

GhostID is licensed under the GNU General Public License version 3 only.
See [LICENSE](LICENSE) for the full terms.
