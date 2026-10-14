# Try GhostID with editable files

This playground demonstrates the current `check`, `diff` and `check-plan` interfaces with editable synthetic inputs.

No AWS account, credentials, AWS CLI, Terraform installation, or network connection is needed to run these examples. Install Go 1.23 or later to build GhostID.

All organizations, repositories, roles, account numbers, and the plan in this folder are synthetic examples. The plan is not a real Terraform export. The ARNs are ordinary strings that GhostID compares locally.

## Windows PowerShell

The files are included under `examples/playground/`. Open PowerShell in the GhostID repository root.

Build once:

~~~powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
~~~

Run the narrow policy:

~~~powershell
.\examples\playground\try.ps1
$LASTEXITCODE
~~~

Expected: 3 checked, 1 approved_access, 2 not_admitted, 0 violations, exit 0.

Run a broader policy using the same inventory and approval contract:

~~~powershell
.\examples\playground\try.ps1 -Policy .\examples\playground\policy-broad.json
$LASTEXITCODE
~~~

Expected: 3 checked, 1 approved_access, 1 violation, 1 not_admitted, exit 1. The research-app identity is the concrete unapproved witness.

Compare the two policies:

~~~powershell
.\examples\playground\try.ps1 -Mode diff
$LASTEXITCODE
~~~

Expected: 1 access_added and 1 new_violation, exit 1.

Check the corrected policy:

~~~powershell
.\examples\playground\try.ps1 -Policy .\examples\playground\policy-corrected.json
$LASTEXITCODE
~~~

Expected: research-app is explicitly denied, no violations among these candidates, exit 0.

Try the synthetic plan adapter:

~~~powershell
.\examples\playground\try.ps1 -Mode check-plan
$LASTEXITCODE
~~~

Expected: selected resource aws_iam_role.demo, planned_arn_matched, one violation, exit 1.

Switch any example to machine-readable output with -Format json.

The runner invokes the ordinary CLI with file paths. It generates candidates using explicit UTF-8 handling, reads the declared role from the approval contract unless you supply -Role, and preserves the analysis exit code. No fixture-specific logic is inside GhostID.

The runner creates `candidates.json` beside these files. That generated output is ignored by Git; edit the inventory and rerun to regenerate it.

The narrow, broad, corrected, diff and synthetic-plan examples were verified on
Windows with Windows PowerShell 5.1 and PowerShell 7, in both JSON and text
formats. Unsupported and malformed inputs preserved exits 2 and 3. Generated
candidates use UTF-8 without a BOM.

## Use your own input files

Edit:
- inventory.json: which provider, audiences, repositories, subject formats, and contexts to examine.
- contract.json: which exact full identities are approved and the declared role.
- policy-narrow.json or another policy file: the actual trust rules to analyze.

You do not need to rebuild after editing JSON.

Keep intent independent of the actual policy: do not automatically approve every identity admitted by a broad policy. Include meaningful unapproved candidate contexts to probe the boundary.

You can pass arbitrary paths:

~~~powershell
.\examples\playground\try.ps1 -Inventory C:\your-inputs\inventory.json -Contract C:\your-inputs\contract.json -Policy C:\your-inputs\trust.json
$LASTEXITCODE
~~~

The exact contract approval schema requires providerArn, aud, and sub. A repository name alone is insufficient. The inventory has an explicit subjectFormat per repository; use the format your real repository actually uses for any later live validation.

## Direct CLI use

The runner is optional. From the repository root:

~~~powershell
$root = Join-Path (Get-Location) 'examples/playground'
$prev = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $json = & .\bin\ghostid.exe generate --inventory (Join-Path $root 'inventory.json')
    $gen = $LASTEXITCODE
    if ($gen -ne 0) { throw 'Generation failed' }
    [IO.File]::WriteAllText((Join-Path $root 'candidates.json'), ($json -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
} finally {
    [Console]::OutputEncoding = $prev
}
$contract = Join-Path $root 'contract.json'
$role = (Get-Content -LiteralPath $contract -Raw -Encoding UTF8 | ConvertFrom-Json).roleArn
.\bin\ghostid.exe check --policy (Join-Path $root 'policy-broad.json') --contract $contract --identities (Join-Path $root 'candidates.json') --role $role --format text
$LASTEXITCODE
~~~

macOS/Linux equivalent:

~~~sh
go build -o bin/ghostid ./cmd/ghostid
if json=$(./bin/ghostid generate --inventory examples/playground/inventory.json); then
  printf '%s\n' "$json" > examples/playground/candidates.json
else
  exit "$?"
fi
./bin/ghostid check --policy examples/playground/policy-broad.json --contract examples/playground/contract.json --identities examples/playground/candidates.json --role arn:aws:iam::123456789012:role/demo-role --format text
~~~

## Real inputs and AWS

GhostID currently analyzes supplied files. It does not discover your GitHub organization or AWS account automatically.

If you already have a real role trust policy, save the raw trust-policy JSON and pass it to check. If someone supplies a Terraform saved-plan JSON export, pass it to check-plan with the exact resource address. Those file analyses require no AWS login.

Terraform's export command for an existing saved plan is terraform show -json saved.tfplan. Keep that export separate from GhostID. Generating an AWS-backed Terraform plan may require provider credentials and cloud reads; running GhostID against the resulting JSON does not.

An AWS account or access to an existing account becomes necessary when you create actual IAM providers/roles or verify a real GitHub Actions OIDC role assumption. Those live operations are later project stages.

References:
- https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html
- https://developer.hashicorp.com/terraform/cli/commands/show

## Interpretation

check: exit 0 means no violations among supplied candidates; 1 means definite violations; 2 means incomplete analysis; 3 means error.

diff: exit 0 means no NEW violations, even if persistent violations remain. Use check to assess the after policy's current contract compliance.

All results are static and finite-candidate conclusions. No authentic token or deployed AWS access is proven by these examples.

The [historical Block 9 review](../../docs/reviews/block9.md) concerns its pinned
commit. See [contracts](../../docs/contracts.md) and
[inventories](../../docs/inventories.md) for the input rules.
