# Reproducible Terraform trust lab

Block 11 is a synthetic, undeployed lab pinned to Terraform 1.16.5 and
hashicorp/aws 6.68.0. HCL in [modules/model](modules/model) is the sole source
of policies, contract and inventory. The separate developer helper prepares
artifacts, not an authorization verdict. It has no apply operation.

The public GhostID commands remain offline. Tool/provider acquisition needs
networking; the subsequent lab uses local tools and a provider mirror.
Authenticated deployment is manual and separately authorized.

## Explicit parameters and identity formats

Start with [immutable.tfvars.json](examples/immutable.tfvars.json). Account
123456789012, owner ghostid-lab (ID "123456"), production-deploy (ID "456789")
and experimental (ID "987654") are synthetic labels. They establish no account
ownership or token issuance. [legacy.tfvars.json](examples/legacy.tfvars.json)
is an explicit alternative.

Inspect the effective repository and organization OIDC settings, including
custom templates. Names and age do not establish format. The lab supports only
the two stated formats; observing actual tokens remains Block 12 work.
See [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

Use one `lab` object. Unknown fields, nulls and non-string values are rejected
before Terraform can coerce numeric IDs. The model centralizes validation.
Strings remain untrimmed and case-preserving.

| Parameter | Rule |
|---|---|
| account_id | Required string, exactly 12 ASCII digits |
| region | Required commercial region such as us-east-1; noncommercial prefixes rejected |
| github_owner, approved_repo, experimental_repo | Ordinary ASCII names, 1–100 characters; repositories distinct ignoring case |
| subject_format | Required exact immutable or legacy; no inference or custom/mixed templates |
| owner_id, approved_repo_id, experimental_repo_id | Canonical positive decimal strings required only for immutable; repository IDs distinct; omit in legacy |
| role_name | Default ghostid-lab-trust; IAM name up to 64 characters with ghostid-lab- prefix |
| role_path | Default /ghostid-lab/; optional ASCII subpaths underneath, no dot/parent components |
| main_branch | Default main; short ASCII ref, no wildcards/controls/refs/ or invalid ref components; feature/demo reserved |
| provider_mode | Default reuse; exact reuse or create |
| existing_provider_arn | Required for reuse, canonical GitHub provider ARN for the account; absent for create |

Separate `trust_mode` defaults to narrow and accepts narrow/broad/corrected.
Cloud additionally requires explicit `aws_profile`, which never enters
exported identity inputs. Names/refs intentionally use an ordinary ASCII demo
subset, not all possible GitHub or IAM names.

The region allowlist follows the [documented commercial region codes](https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html);
new regions require an explicit model update rather than accepting invented codes.

| Mode | Proposed policy | Fixed approval |
|---|---|---|
| narrow | Exact approved-main Allow | Approved main only |
| broad | Organization-main StringLike Allow | Approved main only |
| corrected | Broad Allow, then exact experimental-main Deny | Approved main only |

Legacy subject: `repo:OWNER/REPO:ref:refs/heads/BRANCH`.
Immutable subject: `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`.
Broad patterns replace the repository part with `*`. Every statement has the
declared canonical GitHub provider, action sts:AssumeRoleWithWebIdentity and
audience sts.amazonaws.com.

Inventory order is approved main, approved feature/demo, approved tag v1,
approved environment production, approved pull request, experimental main.
Legacy ID fields are absent; immutable IDs are strings. Contract and inventory
are independent of mode. Subjects remain opaque to GhostID.

## Tool acquisition and provider mirror

Obtain Terraform from the [official 1.16.5 release](https://releases.hashicorp.com/terraform/1.16.5/).
Verify its archive against published SHA256SUMS before extracting. Tooling,
mirrors and outputs belong under ignored bin/.

| Archive | SHA-256 |
|---|---|
| windows_amd64 | 01700102b7291f95c0ab61394b55bfd5f57a12ac65632c2c1958691c8cf438ef |
| linux_amd64 | 2bc2fcfff033265c9e02ca0351f01794eb122f62a9b2a49a3294b9e49eaab5e4 |
| darwin_amd64 | 9809158e481cf2d3a8433e59179f397b8edb5172397711bd98f6bb32edcaf53b |
| darwin_arm64 | ecdef65e24193d627f27c39baeda31295f08c938d8a3d4764f442fb916d4b7dc |

PowerShell 5.1/7 acquisition:

```powershell
$toolDir = Join-Path (Get-Location) 'bin/terraform-1.16.5'
if (Test-Path -LiteralPath $toolDir) { throw 'Choose a fresh tool directory' }
[void][IO.Directory]::CreateDirectory($toolDir)
$archive = Join-Path $toolDir 'terraform.zip'
$url = 'https://releases.hashicorp.com/terraform/1.16.5/terraform_1.16.5_windows_amd64.zip'
Invoke-WebRequest -UseBasicParsing $url -OutFile $archive
$expected = '01700102b7291f95c0ab61394b55bfd5f57a12ac65632c2c1958691c8cf438ef'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw 'Terraform checksum mismatch'
}
Expand-Archive -LiteralPath $archive -DestinationPath $toolDir
$tf = Join-Path $toolDir 'terraform.exe'
& $tf version
if ($LASTEXITCODE -ne 0) { throw 'Terraform unavailable' }
```

Linux acquisition; on macOS select the correct darwin archive/hash above and
use `shasum -a 256`:

```sh
mkdir -p bin/terraform-1.16.5 || exit "$?"
curl --fail --location \
  https://releases.hashicorp.com/terraform/1.16.5/terraform_1.16.5_linux_amd64.zip \
  --output bin/terraform-1.16.5/terraform.zip || exit "$?"
printf '%s  %s\n' \
  2bc2fcfff033265c9e02ca0351f01794eb122f62a9b2a49a3294b9e49eaab5e4 \
  bin/terraform-1.16.5/terraform.zip | sha256sum --check --strict || exit "$?"
unzip -q bin/terraform-1.16.5/terraform.zip -d bin/terraform-1.16.5 || exit "$?"
tf="$PWD/bin/terraform-1.16.5/terraform"
```

The two AWS roots contain genuinely generated locks for Windows/Linux amd64
and macOS amd64/arm64. Never handwrite hashes. Prepare the current platform's
mirror while networking is available:

```powershell
$env:CHECKPOINT_DISABLE = '1'
& $tf '-chdir=lab/terraform/offline-plan' init '-backend=false' '-input=false' '-lockfile=readonly'
if ($LASTEXITCODE -ne 0) { throw 'Provider init failed' }
$mirror = Join-Path (Get-Location) 'bin/provider-mirror'
& $tf '-chdir=lab/terraform/offline-plan' providers mirror $mirror
if ($LASTEXITCODE -ne 0) { throw 'Provider mirror failed' }
```

```sh
export CHECKPOINT_DISABLE=1
"$tf" -chdir=lab/terraform/offline-plan init -backend=false -input=false -lockfile=readonly || exit "$?"
mirror="$PWD/bin/provider-mirror"
"$tf" -chdir=lab/terraform/offline-plan providers mirror "$mirror" || exit "$?"
```

For an intentional pin update, regenerate using `providers lock` with
`-platform=windows_amd64 -platform=linux_amd64 -platform=darwin_amd64
-platform=darwin_arm64`. The helper installs from the mirror only, with no
registry fallback.

## Render and check without an account

render strictly decodes tfvars, copies configuration into fresh private
workspaces, initializes local modules, creates a provider-free saved plan and
runs show -json. It accepts native plan exits 0/2 and requires a known,
nonsensitive string bundle_json. Console is not a validity oracle. Existing
parsers validate policies, contract/role and inventory; generate runs once.
Publication is atomic and existing output directories are refused.

PowerShell 5.1/7 from the repository root:

```powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }
go build -o bin/ghostid-lab.exe ./cmd/ghostid-lab
if ($LASTEXITCODE -ne 0) { throw 'Helper build failed' }
$ghost = Join-Path (Get-Location) 'bin/ghostid.exe'
$helper = Join-Path (Get-Location) 'bin/ghostid-lab.exe'
$out = Join-Path (Get-Location) 'bin/lab-immutable'
& $helper render --vars lab/terraform/examples/immutable.tfvars.json --ghostid $ghost --terraform $tf --out $out
if ($LASTEXITCODE -ne 0) { throw 'Render failed' }
$role = (Get-Content (Join-Path $out 'manifest.json') -Raw | ConvertFrom-Json).role_arn
foreach ($case in @(
    @{Mode='narrow';Exit=0}, @{Mode='broad';Exit=1}, @{Mode='corrected';Exit=0}
)) {
    foreach ($format in @('json','text')) {
        $arguments = @('check','--policy',"$out/policy-$($case.Mode).json",
            '--contract',"$out/contract.json",'--identities',"$out/candidates.json",
            '--role',$role,'--format',$format)
        & $ghost @arguments
        $code = $LASTEXITCODE
        if ($code -ne $case.Exit) { throw "Unexpected check exit $code" }
    }
}
```

macOS/Linux:

```sh
go build -o bin/ghostid ./cmd/ghostid || exit "$?"
go build -o bin/ghostid-lab ./cmd/ghostid-lab || exit "$?"
ghost="$PWD/bin/ghostid"; helper="$PWD/bin/ghostid-lab"; out="$PWD/bin/lab-immutable"
"$helper" render --vars lab/terraform/examples/immutable.tfvars.json \
  --ghostid "$ghost" --terraform "$tf" --out "$out" || exit "$?"
role=$(cat "$out/role.txt") || exit "$?"
for mode in narrow broad corrected; do
  case "$mode" in broad) expected=1 ;; *) expected=0 ;; esac
  for format in json text; do
    if "$ghost" check --policy "$out/policy-$mode.json" \
      --contract "$out/contract.json" --identities "$out/candidates.json" \
      --role "$role" --format "$format"; then code=0; else code=$?; fi
    [ "$code" -eq "$expected" ] || exit 3
  done
done
```

For legacy substitute examples/legacy.tfvars.json and a fresh lab-legacy output.
No execution-policy change or PowerShell JSON redirection is needed.

| Mode | Checked | Approved access | Violations | Not admitted | Indeterminate | Exit |
|---|---:|---:|---:|---:|---:|---:|
| narrow | 6 | 1 | 0 | 5 | 0 | 0 |
| broad | 6 | 1 | 1 | 4 | 0 | 1 |
| corrected | 6 | 1 | 0 | 5 | 0 | 0 |

Broad /5 shows Allow /Statement/0. Corrected /5 retains explicit_deny and
Deny /Statement/1; /0 remains approved access.

Exports: policy-narrow.json, policy-broad.json, policy-corrected.json,
contract.json, inventory.json, candidates.json, role.txt, resource.txt,
input.tfvars.json and manifest.json. Terraform JSON strings and generated
candidate bytes are retained, UTF-8 without BOM, with final LF for text labels
and raw JSON string exports. These are configuration proposals.

## Compare under fixed intent

All calls reuse the same contract and candidates. Both subject/report formats
have these expectations: narrow→broad adds/new 1, broad→corrected removes/resolves
1, broad→broad persistent 1/new 0, narrow→narrow unchanged admitted 1/not admitted
5. Broad→broad exits 0 despite after-check violations; no-new is not compliance.

```powershell
foreach ($case in @(
    @{Before='narrow';After='broad';Exit=1},
    @{Before='broad';After='corrected';Exit=0},
    @{Before='broad';After='broad';Exit=0},
    @{Before='narrow';After='narrow';Exit=0}
)) {
    foreach ($format in @('json','text')) {
        $arguments = @('diff','--before-policy',"$out/policy-$($case.Before).json",
            '--after-policy',"$out/policy-$($case.After).json",
            '--contract',"$out/contract.json",'--identities',"$out/candidates.json",
            '--role',$role,'--format',$format)
        & $ghost @arguments
        $code = $LASTEXITCODE
        if ($code -ne $case.Exit) { throw "Unexpected diff exit $code" }
    }
}
```

```sh
compare_lab() {
  for format in json text; do
    if "$ghost" diff --before-policy "$out/policy-$1.json" \
      --after-policy "$out/policy-$2.json" --contract "$out/contract.json" \
      --identities "$out/candidates.json" --role "$role" --format "$format"; then
      code=0
    else code=$?; fi
    [ "$code" -eq "$3" ] || return 3
  done
}
compare_lab narrow broad 1 || exit "$?"
compare_lab broad corrected 0 || exit "$?"
compare_lab broad broad 0 || exit "$?"
compare_lab narrow narrow 0 || exit "$?"
```

## Genuine fresh-state samples

offline-plan uses nonfunctional credentials, empty profile files, disabled
metadata and credential/account/region skip flags. It copies no state and has
no data sources. IAM/STS endpoints and proxies point at a loopback rejecting
guard. Inherited AWS credential/profile/token variables and Terraform overrides
are stripped; checkpoint calls are disabled. Any guard connection fails.
CI additionally disables external networking in a namespace. Dummy/skip settings
are entirely absent from cloud.

plan-sample verifies parent artifact/source/lock hashes and reuses candidate
bytes without generation. Use a fresh output for every mode:

```powershell
foreach ($case in @(
    @{Mode='narrow';Exit=0}, @{Mode='broad';Exit=1}, @{Mode='corrected';Exit=0}
)) {
    $sample = Join-Path (Get-Location) "bin/plan-$($case.Mode)-immutable"
    $arguments = @('plan-sample','--bundle',$out,'--mode',$case.Mode,
        '--provider-mirror',$mirror,'--terraform',$tf,'--out',$sample)
    & $helper @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Sample preparation failed' }
    foreach ($format in @('json','text')) {
        $arguments = @('check-plan','--plan',"$sample/plan.json",
            '--resource','module.lab.aws_iam_role.this','--contract',"$out/contract.json",
            '--identities',"$out/candidates.json",'--role',$role,'--format',$format)
        & $ghost @arguments
        $code = $LASTEXITCODE
        if ($code -ne $case.Exit) { throw "Unexpected check-plan exit $code" }
    }
}
```

```sh
for mode in narrow broad corrected; do
  case "$mode" in broad) expected=1 ;; *) expected=0 ;; esac
  sample="$PWD/bin/plan-$mode-immutable"
  "$helper" plan-sample --bundle "$out" --mode "$mode" --provider-mirror "$mirror" \
    --terraform "$tf" --out "$sample" || exit "$?"
  for format in json text; do
    if "$ghost" check-plan --plan "$sample/plan.json" \
      --resource module.lab.aws_iam_role.this --contract "$out/contract.json" \
      --identities "$out/candidates.json" --role "$role" --format "$format"; then
      code=0
    else code=$?; fi
    [ "$code" -eq "$expected" ] || exit 3
  done
done
```

Outputs include original plan.tfplan and exact plan.json, fixed contract,
candidates, labels, variables and manifest. ARN remains genuinely unknown:
check-plan reports declared_role_only. Values and availability masks are never
patched. Native Terraform changes exit 2 is accepted preparation; GhostID exit
2 is incomplete analysis. The helper exits 0 or 3.

## Manifests and failures

Version-1 lab manifests record source_kind (configuration_render,
fresh_state_saved_plan or supplied_saved_plan), tool/provider versions,
declared role/resource/resolved parameters where available, source/input/lock
hashes, sorted artifact hashes, generator executable digest, parent manifest
digest, original native exits and guarded connection count. No timestamps or
credentials are needed. This records byte consistency, not signing, deployed
ownership or AWS access.

Private workspaces are removed after collection. Failed operations retain raw
stdout/stderr, native exit records and a quoted error in a separate fresh
`<out>.diagnostics-*` sibling; no partial output becomes a successful bundle.
Real-plan diagnostics may contain sensitive data. Every operation has a
five-minute deadline and invokes binaries with argument arrays.

## Optional cloud deployment and ownership

No authenticated operation was performed in this block. Use a disposable
account or explicitly authorized sandbox and a short-lived/SSO AWS CLI profile.

1. Copy an example to ignored cloud/private/actual.tfvars.json and fill actual
   account/repository settings and ownership mode.
2. Run `aws sts get-caller-identity --profile PROFILE`; verify account and
   commercial arn:aws: partition.
3. Inspect the exact ARN with `aws iam get-open-id-connect-provider
   --open-id-connect-provider-arn ARN --profile PROFILE`. Reuse only when URL
   and audience match token.actions.githubusercontent.com and sts.amazonaws.com.
   Choose create only after confirming absence.
4. Confirm role absence or exact existing lab-state ownership; do not adopt an
   unmanaged role. Use one local cloud state with one documented owner.
5. Initialize with the committed lock. Cloud uses explicit profile, region and
   allowed_account_ids=[account], with no dummy credentials/skip flags.
6. Prepare/inspect narrow saved plan, export it and run GhostID before any apply.

After manual identity/provider verification and private-input review:

```powershell
$awsProfile = 'YOUR-EXPLICIT-SSO-PROFILE'
& $tf '-chdir=lab/terraform/cloud' init '-input=false' '-lockfile=readonly'
if ($LASTEXITCODE -ne 0) { throw 'Cloud init failed' }
$arguments = @('-chdir=lab/terraform/cloud','plan','-input=false','-detailed-exitcode',
    '-var-file=private/actual.tfvars.json',"-var=aws_profile=$awsProfile",
    '-var=trust_mode=narrow','-out=narrow.tfplan')
& $tf @arguments
$code = $LASTEXITCODE
if ($code -ne 0 -and $code -ne 2) { throw 'Cloud plan failed' }
$export = Join-Path (Get-Location) 'bin/real-narrow-export'
Push-Location lab/terraform/cloud
try {
    & $helper export-plan --plan narrow.tfplan --terraform $tf --out $export
    if ($LASTEXITCODE -ne 0) { throw 'Export failed' }
} finally { Pop-Location }
# out/role must come from a render of the same actual lab parameters.
$arguments = @('check-plan','--plan',"$export/plan.json",
    '--resource','module.lab.aws_iam_role.this','--contract',"$out/contract.json",
    '--identities',"$out/candidates.json",'--role',$role)
& $ghost @arguments
$code = $LASTEXITCODE
if ($code -ne 0) { throw "Resolve check exit $code before deployment" }
```

```sh
profile=YOUR-EXPLICIT-SSO-PROFILE
"$tf" -chdir=lab/terraform/cloud init -input=false -lockfile=readonly || exit "$?"
if "$tf" -chdir=lab/terraform/cloud plan -input=false -detailed-exitcode \
  -var-file=private/actual.tfvars.json "-var=aws_profile=$profile" \
  -var=trust_mode=narrow -out=narrow.tfplan; then code=0; else code=$?; fi
[ "$code" -eq 0 ] || [ "$code" -eq 2 ] || exit 3
export_dir="$PWD/bin/real-narrow-export"
(cd lab/terraform/cloud && "$helper" export-plan --plan narrow.tfplan \
  --terraform "$tf" --out "$export_dir") || exit "$?"
"$ghost" check-plan --plan "$export_dir/plan.json" \
  --resource module.lab.aws_iam_role.this --contract "$out/contract.json" \
  --identities "$out/candidates.json" --role "$role" || exit "$?"
```

export-plan runs only version/show from the caller's **initialized Terraform
root** so the installed provider schema is available. Missing schemas fail;
it never initializes, plans, applies, refreshes or rewrites the supplied plan.
Go captures byte-safe JSON on Windows.

Only after separately authorizing the reviewed saved narrow plan, the manual
deployment command is `terraform -chdir=lab/terraform/cloud apply narrow.tfplan`.
Broad/corrected proposals can be inspected without applying. Proposed and
deployed/read-back evidence are distinct.

The stable resource is module.lab.aws_iam_role.this. Default name/path/session
duration are ghostid-lab-trust, /ghostid-lab/ and 3600. Tags are Project=GhostID,
ManagedBy=Terraform, Purpose=oidc-trust-lab, GitHubOwner=configured owner.
Changing trust mode changes only trust.

Reuse has no provider resource/data lookup. Create owns exactly
module.lab.aws_iam_openid_connect_provider.github[0], issuer
https://token.actions.githubusercontent.com and client audience sts.amazonaws.com.
The role depends on it, but trust uses the declared canonical ARN and stays
known. thumbprint_list is omitted as supported by the
[pinned provider](https://github.com/hashicorp/terraform-provider-aws/blob/v6.68.0/website/docs/r/iam_openid_connect_provider.html.markdown);
no TLS provider or copied certificate hash is added.

Choose ownership when initializing state. Switching create→reuse can propose
provider destruction. Never automatically import a shared provider or toggle
ownership on existing state; review migration separately.

### Least-privilege lifecycle

Scope these API permissions to the exact lab role/provider ARNs wherever the
API supports resource scoping. Review against the
[pinned role implementation](https://github.com/hashicorp/terraform-provider-aws/blob/v6.68.0/internal/service/iam/role.go)
and the pinned OIDC resource lifecycle:

- Role: iam:CreateRole, GetRole, UpdateRole, DeleteRole, UpdateAssumeRolePolicy,
  TagRole, UntagRole.
- Role reads: iam:ListRolePolicies, GetRolePolicy, ListAttachedRolePolicies,
  ListInstanceProfilesForRole.
- Reused provider manual verification: iam:GetOpenIDConnectProvider.
- Owned provider: iam:CreateOpenIDConnectProvider, GetOpenIDConnectProvider,
  DeleteOpenIDConnectProvider, TagOpenIDConnectProvider,
  UntagOpenIDConnectProvider, AddClientIDToOpenIDConnectProvider,
  RemoveClientIDFromOpenIDConnectProvider.
- sts:GetCallerIdentity for manual account verification.

No administrator policy, permission attachment, PassRole or instance-profile
modification permissions are needed for the intended lab. Leave exclusive
attachment-management arguments unset and force_detach_policies=false.
Provider deletion can attempt unexpected attachment/profile cleanup: stop and
review instead of granting cleanup privileges. No thumbprint updates are
part of this configuration.

### State, costs and teardown

Render, mocks and samples use separate temporary state; cloud has one local
deployment state/owner. Ignore .terraform, state/backups, private tfvars, binary
plans, raw real-plan JSON and transient outputs; keep lock files. Plan/state
can expose sensitive values, and sensitive=true is not redaction. Real files
are not ordinary PR artifacts.

Managed resources are one IAM role and optionally one OIDC provider. IAM is
[offered without an additional charge](https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html);
this does not promise all account activity is free. No paid infrastructure is
introduced.

Teardown: reconfirm profile/account/state/tags; inspect policy/profile
attachments and provider sharing and stop if ownership is uncertain. Prepare a
saved `plan -destroy -out=destroy.tfplan` in cloud with the same private
variables/profile. Inspect exact actions and execute only the separately
reviewed plan. Preserve reused providers; stop rather than deleting an owned
provider that became shared. Verify outcomes before removing transient files.
Never delete state first or use prefix-based catch-all cleanup.

## Verification and Block 12 handoff

Normal go test requires no Terraform/AWS. Opt in using
GHOSTID_LAB_INTEGRATION=1, GHOSTID_LAB_TERRAFORM (absolute pinned executable)
and GHOSTID_LAB_PROVIDER_MIRROR (prepared mirror); missing tools then fail.
Run `go test -count=1 -timeout=20m ./internal/lab ./cmd/ghostid-lab`.
Also run Terraform fmt -check -recursive, init/validate on each root, model
test and cloud test. All AWS mocks are explicit, run command=plan and use
valid plan-time mock ARNs.

Ubuntu CI acquires tools first, then runs provider execution and integrations
inside a loopback-only network namespace. No secrets, cloud profiles, OIDC
permission, applies or real-plan uploads. The existing code jobs/policy gate
remain independent. ci.yml is a protected Block 10 control: this PR needs the
documented maintainer review exception; do not relax the gate.

Record separately: configuration validated/mocked; genuine Terraform artifacts
checked; deployment/read-back only if separately exercised; OIDC/STS deferred
to Block 12. Local Windows checks do not establish hosted/Linux/macOS success.
Hand off subject settings, names/IDs, declared role/provider ARNs, exact resource
address, manifests and reviewed narrow deployment instructions. No tokens,
collectors, canary resources or live permission probes belong in this block.

### Delivery evidence

Local Windows delivery checks used Go 1.27.0, Terraform 1.16.5 and AWS 6.68.0:

| Evidence level | Recorded result |
|---|---|
| Configuration | fmt/validate passed; 29 model tests and 6 explicit plan-only mock runs passed |
| Genuine Terraform artifacts | Both subject formats, all three modes, JSON/text check/diff/check-plan passed; seven fresh create cases including owned-provider creation retained unknown role ARN and zero guarded connections |
| Collection and compatibility | Snapshot/fault tests, formatting, vet, regular/full uncached offline Go suites and native builds passed; 48 old-command stdout/stderr/exit comparisons matched the retained Block 10 binary |
| Hosted/platform execution | Workflow lint passed; Ubuntu namespace/hosted CI and macOS execution have not been run locally |
| Deployment/read-back | Not performed |
| OIDC/STS | Deferred to Block 12 |

The delivery run also retained a synthetic immutable bundle and broad saved
plan under ignored bin/lab-block11-immutable and bin/lab-block11-broad-plan.
Reproduce with the commands above using fresh output directories. Their
manifests describe local artifacts; none of this evidence proves AWS access.

Related: [plan adapter](../../docs/terraform-plans.md),
[controlled OIDC observations](../oidc/README.md),
[contracts](../../docs/contracts.md), [inventories](../../docs/inventories.md),
[reports](../../docs/reporting.md), [diff](../../docs/diff.md),
[semantics](../../docs/supported-semantics.md), [CI](../../docs/ci.md).
