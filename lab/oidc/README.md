# Manual controlled OIDC lab

Block 12 supplies code and a workflow template. No live case has been run.
Use only a dedicated account/role and two repositories you control. Read the
[protocol and schema](../../docs/live-verification.md) and
[Block 11 lifecycle runbook](../terraform/README.md) first.

## Tools and account-free verification

The public CLI remains offline. Build/check the helper locally:

```powershell
$env:Path = "C:\Program Files\Go\bin;$env:Path"
$env:GOCACHE = Join-Path (Get-Location) 'bin/go-cache'
$env:GOMODCACHE = Join-Path (Get-Location) 'bin/go-mod-cache'
$env:GOPROXY = 'off'; $env:GOTOOLCHAIN = 'local'
gofmt -l . # Require exit 0 and no filenames.
go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'Vet failed' }
go test -count=1 ./...
if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
go build -o bin/ghostid-probe.exe ./cmd/ghostid-probe
if ($LASTEXITCODE -ne 0) { throw 'Probe build failed' }
```

```sh
export GOPROXY=off GOTOOLCHAIN=local
formatted=$(gofmt -l .) || exit "$?"
[ -z "$formatted" ] || exit 3
go vet ./... || exit "$?"
go test -count=1 ./... || exit "$?"
go build -o bin/ghostid ./cmd/ghostid || exit "$?"
go build -o bin/ghostid-probe ./cmd/ghostid-probe || exit "$?"
```

Optional account-free integrations use explicit absolute tools:
`GHOSTID_PROBE_TERRAFORM` (Terraform 1.16.5) and `GHOSTID_PROBE_AWSCLI`
(AWS CLI 2.37.12). Run `go test -count=1 -v ./internal/labprobe`.
Configured missing tools fail; absent variables skip only these opt-in tests.
The AWS protocol test calls a synthetic loopback endpoint, not AWS.

Acquire [AWS CLI 2.37.12](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
from the official versioned installer. Never use an unverified runner default.
The template verifies the Linux archive hash and detached signature against
the included public key (fingerprint below) before installing in RUNNER_TEMP.
Windows: verify the MSI's Authenticode status is Valid and its signer is Amazon
Web Services before installation or administrative extraction. No execution
policy change is necessary.

| Official archive | SHA-256 verified during delivery |
|---|---|
| AWSCLIV2-2.37.12.msi | 6bfcfaf5e2f630a4c6ea1abc78d3cd036abaff061da754383e63ddf66d402aa6 |
| awscli-exe-linux-x86_64-2.37.12.zip | e6d3c672fb36ed4b12c354c39a993eee2b34da1437cafb10bac4480840cfa83f |

Signing key: `FB5DB77FD5C118B80511ADA8A6310ACC4672475C`, obtained from
the official AWS installation documentation. A digest records consistency;
the signature/publisher check authenticates the installer acquisition.

## Freeze actual settings and install

1. Use actual Block 11 parameters. Inspect effective repository/organization
   OIDC settings and custom templates. Select one supported subject mode; do
   not infer it from repository age/name. Native token observation happens later.
2. Render once and freeze all input bytes. Use only approved main in the contract.
3. Copy experiment.example.json to an ignored/private local experiment.json.
   Fill actual account/repositories/IDs, role/provider/resource, region, source
   revision and the manifest/contract/inventory/candidate/narrow-policy hashes.
   The reviewed cleanup method is restore_narrow.
4. Publish/review the helper source before installation. Create a Git bundle at
   the exact reviewed Block 12 commit, without unrelated working changes:

   ```sh
   revision=FULL_REVIEWED_BLOCK12_COMMIT
   git bundle create bin/ghostid-probe-source.bundle "$revision" || exit "$?"
   git bundle verify bin/ghostid-probe-source.bundle || exit "$?"
   sha256sum bin/ghostid-probe-source.bundle
   ```

   PowerShell uses `Get-FileHash -Algorithm SHA256`; inspect each native exit.
   A bundle avoids cross-private-repository read tokens. It contains source Git
   objects, not credentials; review its provenance before copying.
5. In each controlled repository, install probe.yml as
   `.github/workflows/ghostid-probe.yml`; set SOURCE_SHA, SOURCE_BUNDLE_SHA256
   and CASE_NAME to approved or experimental. Copy the source bundle to
   `.ghostid-live/source.bundle`, the public key to
   `.ghostid-live/aws-cli-public-key.asc`, and the same experiment.json to
   `.ghostid-live/experiment.json`. Review/commit on the configured main branch.
6. Before each phase, copy the exact nonsecret before snapshot directory to
   `.ghostid-live/phases/PHASE/before` in both repositories. Do not copy state,
   tfvars/private profile data, real plans or credentials. The workflow builds
   clean detached source with VCS stamps and records both source and workflow
   revisions. It never builds arbitrary PR code.

Both repositories must permit manual Actions and the pinned actions. The only
OIDC grant is in the installed observation job. Do not add environments or
OIDC/AWS credentials to the existing GhostID CI/policy-gate workflows. Any
approval arrangement must preserve the branch-context job. Template edits are
owner-reviewed code, not a privileged tamper-proof verification service.

## Operator-owned phase procedure

A live run requires separate explicit authorization. Prepare tools and reviewed
cleanup before broadening trust. Use the same Block 11 cloud root/state/profile
and exact saved-plan rollout. IAM preparation/readback permissions stay local.
Snapshot reads need sts:GetCallerIdentity, iam:GetRole, iam:ListRolePolicies,
iam:ListAttachedRolePolicies and iam:GetOpenIDConnectProvider scoped to the
selected resources where supported. Probe jobs get none of these IAM grants.

For each phase, prepare a saved Terraform plan with the same private variables,
explicit profile and selected trust_mode. Export/check-plan it before applying.
Review broad's intentional violation; an expected check exit 1 is evidence to
review, not permission to apply automatically. Apply only the authorized saved
plan. Use Block 11's accurate cloud configuration, never dummy offline settings.

Before capture, Windows (from a clean source build):

```powershell
$probe = Join-Path (Get-Location) 'bin/ghostid-probe.exe'
$experiment = Join-Path (Get-Location) 'bin/private-live/experiment.json'
$bundle = Join-Path (Get-Location) 'bin/actual-render'
$aws = 'ABSOLUTE_VERIFIED_AWS_CLI_PATH'
$profile = 'EXPLICIT_SANDBOX_SSO_PROFILE'
$phase = 'narrow'
$before = Join-Path (Get-Location) "bin/live-snapshots/$phase/before"
& $probe snapshot --experiment $experiment --bundle $bundle --phase $phase `
    --capture before --aws $aws --profile $profile --out $before
if ($LASTEXITCODE -ne 0) { throw 'Resolve readback/settling before probing' }
```

macOS/Linux preparation/readback (token execution stays hosted):

```sh
probe="$PWD/bin/ghostid-probe"
experiment="$PWD/bin/private-live/experiment.json"
bundle="$PWD/bin/actual-render"
aws=ABSOLUTE_VERIFIED_AWS_CLI_PATH
profile=EXPLICIT_SANDBOX_SSO_PROFILE
phase=narrow
"$probe" snapshot --experiment "$experiment" --bundle "$bundle" --phase "$phase" \
  --capture before --aws "$aws" --profile "$profile" \
  --out "$PWD/bin/live-snapshots/$phase/before" || exit "$?"
```

Use fresh paths for every attempt. If a before capture fails, do not reuse its
directory as a passing snapshot; retain the evidence and choose a fresh attempt.
One operator coordinates both repositories; never run phases concurrently.

Dispatch the approved repository workflow from the configured main ref using
the Actions UI or the owner's `gh workflow run ghostid-probe.yml --repo OWNER/APPROVED
--ref MAIN --field phase=PHASE`. Wait, inspect the run's conclusion and download
the named artifact (`gh run download RUN_ID --repo OWNER/APPROVED --name ARTIFACT
--dir FRESH_DIRECTORY`). Run IDs/artifact names come from actual runs.

Copy the approved artifact's **case directory**, unchanged, into the experimental
repository at `.ghostid-live/phases/PHASE/approved`. Commit that nonsecret report,
then dispatch experimental on its main ref. Preserve the original approved
artifact in local collection. The experimental job requires its control hash;
changing its report after dispatch prevents final alignment.

After both jobs finish, capture `--capture after` with a fresh output path
`bin/live-snapshots/PHASE/after`, before changing trust. All requests must fall
between the matching snapshots within 20 minutes. Repeat sequentially:

| Phase | Approved main | Experimental main | Static six-row counts |
|---|---|---|---|
| narrow | Target session confirmed | Authorization denial | approved 1, violations 0, not admitted 5 |
| broad | Target session confirmed | Target session confirmed; outside contract | approved 1, violations 1, not admitted 4 |
| corrected | Target session confirmed | Authorization denial; static explicit_deny /Statement/1 | approved 1, violations 0, not admitted 5 |

Missing, failed, stale or cancelled jobs remain incomplete. A passing observation
job is not phase/suite verification. Do not repeat unexpected success until a
denial appears and discard the success; preserve every attempt/report.

## Restore and collect

Restore the reviewed narrow trust through the same state and saved-plan process,
including after a failed broad/corrected experiment. Capture
`--phase narrow --capture cleanup --out bin/live-cleanup` using the same profile.
Readback must establish unchanged RoleId/provider and the original narrow trust.
Restoration failures remain outstanding; never report a clean experiment with
the role left broad.

Collect downloaded case directories under a single fresh local runs directory.
Do not flatten/overwrite files from different repositories/phases. Snapshots
use phase/before and phase/after subdirectories. Then:

```powershell
& $probe collect --experiment $experiment --runs bin/live-runs `
    --snapshots bin/live-snapshots --cleanup bin/live-cleanup --out bin/live-summary
$code = $LASTEXITCODE
Get-Content -LiteralPath bin/live-summary/summary.md -Encoding UTF8
if ($code -ne 0) { throw "Experiment incomplete/discrepant: exit $code" }
```

```sh
if "$probe" collect --experiment "$experiment" --runs bin/live-runs \
  --snapshots bin/live-snapshots --cleanup bin/live-cleanup --out bin/live-summary; then
  code=0
else code=$?; fi
cat bin/live-summary/summary.md || exit "$?"
[ "$code" -eq 0 ] || exit "$code"
```

Expect only the six canonical cases to produce live_verified. An implementation
test using synthetic reports is not live evidence. Broad's confirmed outside-
contract assumption remains prominent even when collection exits 0.

Narrow restoration blocks new experimental assumptions; issued sessions are
not assumed revoked. Keep 900-second sessions, use them only for identity proof,
and record their expiration. Any session-revocation control is a separate
authorized lab operation. Destroying the lab is a manual Block 11 alternative:
inspect saved destroy actions, preserve reused providers, stop if owned providers
became shared, and verify exact outcomes before removing state. The canonical
collector closes on narrow restoration; destroy-only evidence is not substituted.

## Current live checklist

All six cases are **not run**: narrow approved/experimental, broad approved/
experimental, corrected approved/experimental. Deployment/readback/cleanup
have not occurred. Account-free local checks establish implementation readiness
only; hosted acquisition, artifact delivery and actual OIDC/STS remain unverified.
