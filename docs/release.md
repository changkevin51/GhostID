# Release candidates

GhostID v0.1.0-rc.1 is a **preview**. It is verified offline and natively on
the platforms listed below. Live AWS collection, live GitHub collection and the
controlled OIDC/STS cases have **not** been performed. GhostID is licensed under
the [GNU General Public License version 3 only](../LICENSE) (`GPL-3.0-only`).

## Contents and platforms

Each archive contains `ghostid`, `ghostid-aws` and `ghostid-github`, the
top-level `LICENSE`, `README.md`, `RELEASE-NOTES.md`, `assets/ghostid-banner.jpg`,
`docs/*.md`, the editable
playground (`examples/playground/`) and `examples/github/selection.json`.
Links to developer labs, source files and fixtures that are not packaged open
the source repository; links to included documentation remain local.

| Binary | Status |
|---|---|
| `ghostid` | Core offline analysis |
| `ghostid-aws` | Optional read-only collector, implementation_ready; never run against a live account |
| `ghostid-github` | Optional read-only collector, implementation_ready; never run against live GitHub |

`ghostid-ci`, `ghostid-lab` and `ghostid-probe` are developer tools and stay
source-only. The AWS CLI, Terraform, provider caches, credentials, tokens and
collection captures are never redistributed.

| Target | Archive | Native evidence |
|---|---|---|
| windows/amd64 | `.zip` | Local suite, host smoke and manual demo |
| linux/amd64 | `.tar.gz` | Local Linux suite, extracted-archive smoke and demo with Go 1.27.2 |
| darwin/arm64 | `.tar.gz` | Cross-compiled only; not natively tested |

## Procedure

Prerequisites: Go and git on PATH, and a committed revision that contains
`docs/releases/<version>.md`.

```sh
go run ./internal/release -version v0.1.0-rc.1 -revision <full-sha> -out bin/release/v0.1.0-rc.1
```

All flags are required. The version must look like `v1.2.3` or `v1.2.3-rc.4`,
the revision must be 40 lowercase hex characters, and `-out` must not exist
while its parent does. `internal/release` is a developer-only helper; it is not
part of any archive.

The helper:

1. Confirms the revision is a commit and reads its commit time.
2. Clones the repository with `core.autocrlf=false` and checks out the revision
   detached, so builds are clean by construction and file bytes equal the
   committed blobs.
3. Builds each binary for each target with `-trimpath -buildvcs=true`,
   `CGO_ENABLED=0`, empty `GOFLAGS`, `GOENV=off` (so a user `go env -w`
   file cannot change the build), `GOWORK=off`, `GOPROXY=off` and
   `GOTOOLCHAIN=local`.
4. Verifies every binary's build information: module path, `vcs.revision`,
   `vcs.modified=false`, target OS and architecture, `CGO_ENABLED=0` and
   `-trimpath=true`.
5. Stages an explicit allowlist and fails closed on any other file, on
   generated or private names (`candidates.json`, `collection.json`,
   `inventory.partial.json`, Terraform state, plans and caches, `private`,
   `outputs`, `*.bin`, `go-cache`) and on secret-like content.
6. Writes archives with sorted entries, explicit directories, the commit time
   as every modification time, fixed modes (0755 for binaries, directories and
   `demo.sh`; 0644 otherwise), zero tar owner ids and a gzip header without
   name or time.
7. Writes `SHA256SUMS` (archives only) and `build-manifest.json` (revision,
   commit time, toolchain, build settings, per-target archive and file hashes,
   binary build information and smoke results).
8. Extracts the host archive with a traversal-safe extractor and runs the
   unpacked binaries: both collectors' `--help`, playground generation (3
   rows), broad check (exit 1, `research-app` violation), corrected check
   (exit 0, explicit Deny), diff narrow→broad (exit 1) and diff broad→broad
   (exit 0 with one persistent violation). Other targets are recorded as
   `not_run`.
9. Publishes the output directory atomically.

### Checks after packaging

- Run the helper a second time into a fresh directory and compare `SHA256SUMS`.
  Equal checksums are same-host repeatability evidence, not a claim of
  bit-for-bit reproducibility across environments.
- Unpack the host archive into a fresh directory and run the walkthrough:

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File examples\playground\demo.ps1 -Verify
  ```

  ```sh
  sh examples/playground/demo.sh --verify
  ```

SHA-256 values establish local consistency, not publisher authenticity. The
archives are unsigned and are not published by this procedure.

## Readiness

Evidence was recorded at implementation revision
`1eda5ad535e93f51afbdf02d7337209fd8eb79ea` with a clean tree; details are in
[evaluation](evaluation.md#recorded-run).
The independent Linux review used clean revision
`56328363e5a9258df25a1b45a588f273598ad207` and Go 1.27.2. For the final
revision, also inspect its pull request's hosted Code CI results.

| Area | Status | Evidence |
|---|---|---|
| Offline correctness and synthetic integration | **Verified locally** | Corpus 69/69 matched; pipeline 6/6 scenarios; full uncached offline suite, 20 packages pass |
| Native platforms | **Windows and Linux verified locally** at the revisions above. Windows used Go 1.27.0 and Windows PowerShell 5.1; Linux used Go 1.27.2 and `sh`. PowerShell 7 not run locally; macOS **not run** | Local evaluation and packaging checks; hosted [base Code CI](https://github.com/changkevin51/GhostID/actions/runs/38661473944) passed on `a9aebd2`; consult the final revision's PR checks |
| Optional installed AWS CLI and real Terraform protocol | **Run locally, account-free**, after tool hashes matched their pins; no network-namespace isolation locally | Opt-in `internal/lab`, `cmd/ghostid-lab`, Terraform lab, `TestInstalledCLIProtocol` and `internal/labprobe` passes; tool SHA-256 values in [evaluation](evaluation.md#recorded-run) |
| Live AWS collector | **Not run** (implementation_ready) | – |
| Live GitHub collector | **Not run** (implementation_ready) | – |
| Controlled OIDC/STS six cases and cleanup | **Not run** | – |
| Local RC packaging | **Passed locally** on Windows at the implementation revision and Linux at `5632836`: all nine binaries had clean revision metadata; each host archive's smoke passed. The extracted Linux walkthrough also passed. macOS was cross-compiled only | `SHA256SUMS` and `build-manifest.json` accompany each build; rebuild from the final revision |

## Live follow-up checklist

Each step is operator-run and separately authorized; no new protocol is
needed.

- **AWS:** an authorized sandbox, a read-only named profile, the verified AWS
  CLI 2.37.12 and an explicit role ARN → `ghostid-aws collect` → review the
  manifest → offline check and diff with an independent contract and frozen
  candidates ([AWS collection](aws-collection.md)).
- **GitHub:** a fine-grained token on two controlled repositories →
  `selection.json` → collect → review readiness, qualifications and subject-mode
  sources → generate once → consume ([GitHub collection](github-collection.md)).
- **OIDC/STS:** the six canonical cases plus narrow restoration and verified
  cleanup ([OIDC lab](https://github.com/changkevin51/GhostID/blob/main/lab/oidc/README.md), [live verification](live-verification.md)).

The preview label may be dropped only after all three pass.

## Owner decisions and blockers

- **License:** GPL-3.0-only; include `LICENSE` in every release archive.
- **Live validation:** the three checks above block any live-verified claim.
- **Hosted CI:** open a pull request targeting `main`, or manually dispatch
  Code CI for the selected branch. A push to a feature branch alone does not
  trigger this workflow; pushes to `main` do. Check the exact final revision's
  Windows, Ubuntu and Terraform lab results before merging.
- **Toolchain:** the local RC uses the developer toolchain; rebuild with the CI
  toolchain (Go 1.27.2) in a clean environment before publication.
- Tagging, publishing and signing are out of scope.
