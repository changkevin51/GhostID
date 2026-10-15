# GhostID guide

GhostID is an offline analyzer for AWS IAM role trust policies and supplied
GitHub OIDC identities. It does not contact GitHub or AWS in its core commands.
Builds require Go 1.23 or later.

## Personal use: review a deployment role

For a solo developer deploying an app with GitHub Actions, first obtain the role
trust policy you intend to review. You can use a file already supplied to you,
make your own AWS read, or use the optional
[AWS collector](aws-collection.md).

The following AWS CLI request is your own read of AWS, not a GhostID network
request. On macOS/Linux, save the result with:

```sh
aws iam get-role --role-name <name> --query Role.AssumeRolePolicyDocument --output json > trust-policy.json
```

In Windows PowerShell, capture the command output and write UTF-8 without a
BOM. The example checks the AWS command's exit immediately:

```powershell
$oldEncoding = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $policy = & aws iam get-role --role-name <name> --query Role.AssumeRolePolicyDocument --output json
    $awsExit = $LASTEXITCODE
    if ($awsExit -ne 0) { throw "AWS read failed: exit $awsExit" }
    [IO.File]::WriteAllText('trust-policy.json', ($policy -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
} finally {
    [Console]::OutputEncoding = $oldEncoding
}
```

Next, declare the intended role label and exact approved identity tuple in a
contract: `roleArn` plus `providerArn`, `aud`, and `sub`. The role is a
user-supplied label; binding it to the `--role` argument does not authenticate
AWS ownership. Approval compares all three identity fields exactly. See
[contract rules](contracts.md).

Create an inventory containing only the repositories and branch, tag,
environment, or pull-request contexts you want to examine. Select
`subjectFormat` explicitly (`legacy` or `immutable`); do not infer a subject
format from repository age or guess how a workflow is configured. See the
[inventory schema and limits](inventories.md).

Build from a source checkout with `go build -o bin/ghostid ./cmd/ghostid`
(Windows: `bin/ghostid.exe`). In an archive the binary is at the root. The
commands below use `ghostid` as the binary name: invoke `./bin/ghostid` from a
source checkout or `./ghostid` from an archive (with the `.exe` suffix on
Windows).

Generate the finite candidate array once from that inventory, save its exact
JSON output as `candidates.json` without a UTF-8 BOM, and reuse those same bytes
for every check and comparison. The [playground](../examples/playground/README.md)
demonstrates safe generation on Windows and POSIX shells.

Check the current trust policy against the contract and candidates:

```text
ghostid check --policy trust-policy.json --contract contract.json --identities candidates.json --role arn:aws:iam::123456789012:role/deploy --format text
```

Before changing trust, compare the current and proposed policy while keeping
the contract and candidate array fixed:

```text
ghostid diff --before-policy current.json --after-policy proposed.json --contract contract.json --identities candidates.json --role arn:aws:iam::123456789012:role/deploy --format text
```

Use your actual declared role label in place of the example. Read
[check classifications](contracts.md) and [diff semantics](diff.md): neither
command infers missing candidates or validates the declared role against AWS.

## Team use: deployment boundaries and regressions

Teams can use a reviewed contract and finite inventory to examine a deployment
boundary before merging a trust-policy change. For a saved Terraform plan, first
create an existing JSON export with `terraform show -json saved.tfplan`, then
use `check-plan` with the exact role resource address and the same contract and
candidates. GhostID reads the export; it does not execute Terraform or a
provider. See the [Terraform plan adapter](terraform-plans.md).

The CI regression gate compares the proposed policy against the base policy
using frozen base contract and inventory inputs. Diff exit 1 means a new
definite violation; exit 0 means no new definite violation, not that persistent
findings are compliant. See [diff](diff.md) and the [CI gate and its limits](ci.md).

## Collecting real inputs

Both optional collectors require explicit scope and separate authorization.
They do not approve identities or evaluate policies; review their outputs
before offline analysis. Neither live collector has been run for this preview.
Both are labeled **implementation_ready**, not live-verified.

For GitHub collection, select only the required repositories in a request and
use a privately configured fine-grained personal access token or existing
GitHub App installation token with access to those repositories. Read
permissions are Metadata for repository identity, Contents for branches/tags
and Git data, and Actions for environments, OIDC settings and workflow catalog.
The default token environment variable is `GH_TOKEN`; the collector does not
create tokens or require the GitHub CLI. See the
[GitHub collection protocol](github-collection.md).

For AWS collection, use an existing explicit named profile, including
authenticated SSO or a short-lived profile, and separately install AWS CLI
2.37.12. The collector does not log in or implement credential-provider
chains. Its reads are STS `GetCallerIdentity` before and after collection, IAM
`GetRole` for selected roles, `GetOpenIDConnectProvider` for exact referenced
providers, and `ListRoles` only in explicitly selected prefix mode. See the
[AWS collection protocol](aws-collection.md).

Review the bundle manifest, selected scope, completeness, qualifications and
failures before using an artifact. A partial bundle is not a full inventory;
do not relabel it or infer unseen coverage. Verify each consumed file's
SHA-256 against its manifest, then generate candidates once and freeze those
bytes for checks and diffs. Hashes establish local consistency, not publisher
authenticity or ownership. Collection does not create the approval contract.
The controlled [OIDC/STS six-case protocol](live-verification.md) is separate
and has not been performed.

## CI rollout

The developer CI helper intentionally fails protected-control review during
initialization until the protected controls are separately reviewed. Do not
adopt proposed controls or helper changes as a result of an analysis run. See
[CI initialization and hosted limits](ci.md).

## Tools by workflow

| Workflow | Additional tools |
|---|---|
| Core analysis and playground demo | Nothing beyond the GhostID binary |
| Building GhostID | Go 1.23 or later |
| `ghostid-aws` collection | AWS CLI 2.37.12 and an existing named profile |
| `ghostid-github` collection | Token with the read permissions documented in [GitHub collection](github-collection.md) |
| Terraform lab | Terraform 1.16.5 and a prepared provider mirror |
| Release-candidate packaging | Go and Git; see [release procedure](release.md) |

The Terraform lab and its account-free plan preparation are documented in
`lab/terraform/README.md` in the source repository.

## Troubleshooting

- If Go is not on PATH on Windows, try
  `C:\Program Files\Go\bin\go.exe`. Go 1.23 or later is needed to build.
- Exit 3 means a usage, input, selection, binding or execution error. Read the
  diagnostic on stderr; the core command leaves stdout empty for input errors.
  Input diagnostics can include source pointers.
- Use UTF-8 without a BOM for JSON. Windows PowerShell 5.1 `>` redirection
  writes UTF-16; do not use it to save GhostID JSON output. Capture
  `$LASTEXITCODE` immediately after each native command.
- If inventory changes but results do not, regenerate `candidates.json` or run
  the playground demo again; a stale candidate array does not update itself.
- PowerShell script execution can be enabled for one process with
  `powershell -NoProfile -ExecutionPolicy Bypass -File ...` or
  `Set-ExecutionPolicy -Scope Process Bypass`. Do not change machine policy.
