# GitHub Actions trust-policy playground

GitHub Actions runs workflow jobs for events such as pushes. A job can request
a short-lived GitHub identity token and ask AWS to use it to assume an IAM role,
an AWS identity with permissions a workload can temporarily use. The role's
trust rule (trust policy) decides which workflows may become that role.
Trusting every repository in an organization is risky: an experimental or
less-protected repository may match the same broad rule as a deployment repo.
This playground uses only synthetic repositories, identities, policies, contracts and a plan; it needs no AWS account, token, AWS CLI, Terraform or network connection.

## Run the walkthrough

The demo locates the binary in either supported layout:

| Layout | Binary |
|---|---|
| Source checkout | `bin/ghostid.exe` on Windows, `bin/ghostid` on macOS/Linux |
| Unpacked release archive | `ghostid.exe` or `ghostid` at the archive root |

From a source checkout, build once and run the script:

```powershell
go build -o bin/ghostid.exe ./cmd/ghostid
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
powershell -NoProfile -ExecutionPolicy Bypass -File .\examples\playground\demo.ps1
```

From an unpacked archive, run the second command from the archive root. On
macOS/Linux, build once and run:

```sh
go build -o bin/ghostid ./cmd/ghostid
sh examples/playground/demo.sh
```

From an unpacked archive, run only `sh examples/playground/demo.sh` from the
archive root. Usage or input errors, including a missing binary, exit 3. The
walkthrough generates `candidates.json` once and reuses those exact bytes for
every later check and diff.

Options:

| PowerShell | POSIX `sh` | Effect |
|---|---|---|
| `-Exe PATH` | `--exe PATH` | Use an explicit GhostID binary instead of searching the two layouts |
| `-Verify` | `--verify` | Exit 1 if any analysis exit differs from the unmodified example |

## What the demo runs

1. Shows which GhostID binary it found.
2. Prints `contract.json` (independent approval list) and `inventory.json` (finite contexts).
3. Generates `candidates.json` once from the inventory.
4. Checks narrow.
5. Checks broad.
6. Diffs narrow to broad.
7. Checks corrected, then diffs broad to corrected.
8. Diffs broad to itself, showing no new violation can retain an existing one.

All check/diff calls use role `arn:aws:iam::123456789012:role/demo-role` and
`--format text`, from either the source or archive root.

### PowerShell manual sequence

```powershell
$root = Join-Path (Get-Location) 'examples/playground'
if (Test-Path -LiteralPath '.\bin\ghostid.exe') {
    $exe = (Resolve-Path -LiteralPath '.\bin\ghostid.exe').Path
} else {
    $exe = (Resolve-Path -LiteralPath '.\ghostid.exe').Path
}
$contract = Join-Path $root 'contract.json'
$candidates = Join-Path $root 'candidates.json'
$role = 'arn:aws:iam::123456789012:role/demo-role'
$exe
Get-Content -LiteralPath $contract -Raw -Encoding UTF8
Get-Content -LiteralPath (Join-Path $root 'inventory.json') -Raw -Encoding UTF8
$encodingBefore = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $jsonLines = & $exe generate --inventory (Join-Path $root 'inventory.json')
    $generateExit = $LASTEXITCODE
    if ($generateExit -ne 0) { throw "Generation failed: exit $generateExit" }
    [IO.File]::WriteAllText(
        $candidates, ($jsonLines -join "`n") + "`n",
        [Text.UTF8Encoding]::new($false)
    )
} finally {
    [Console]::OutputEncoding = $encodingBefore
}
& $exe check --policy (Join-Path $root 'policy-narrow.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
& $exe check --policy (Join-Path $root 'policy-broad.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
& $exe diff --before-policy (Join-Path $root 'policy-narrow.json') --after-policy (Join-Path $root 'policy-broad.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
& $exe check --policy (Join-Path $root 'policy-corrected.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
& $exe diff --before-policy (Join-Path $root 'policy-broad.json') --after-policy (Join-Path $root 'policy-corrected.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
& $exe diff --before-policy (Join-Path $root 'policy-broad.json') --after-policy (Join-Path $root 'policy-broad.json') --contract $contract --identities $candidates --role $role --format text
$LASTEXITCODE
```

### macOS/Linux manual sequence

```sh
root=examples/playground
if [ -x ./bin/ghostid ]; then exe=./bin/ghostid; else exe=./ghostid; fi
contract="$root/contract.json"
candidates="$root/candidates.json"
role=arn:aws:iam::123456789012:role/demo-role
printf 'GhostID: %s\n' "$exe"
cat "$contract"
cat "$root/inventory.json"
temporary="$root/candidates.json.tmp"
generation_ok=0
if "$exe" generate --inventory "$root/inventory.json" >"$temporary"; then
  if mv "$temporary" "$candidates"; then
    generation_ok=1
  else
    code=$?
    rm -f "$temporary"
    printf 'could not publish candidates.json (exit %s); fix the output path and rerun\n' "$code" >&2
  fi
else
  code=$?
  rm -f "$temporary"
  printf 'generation failed (exit %s); fix the inventory and rerun\n' "$code" >&2
fi
if [ "$generation_ok" -eq 1 ]; then
"$exe" check --policy "$root/policy-narrow.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
"$exe" check --policy "$root/policy-broad.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
"$exe" diff --before-policy "$root/policy-narrow.json" --after-policy "$root/policy-broad.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
"$exe" check --policy "$root/policy-corrected.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
"$exe" diff --before-policy "$root/policy-broad.json" --after-policy "$root/policy-corrected.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
"$exe" diff --before-policy "$root/policy-broad.json" --after-policy "$root/policy-broad.json" --contract "$contract" --identities "$candidates" --role "$role" --format text
printf 'exit=%s\n' "$?"
fi
```

## Expected outcomes

| Step | Exit | Counts or result |
|---|---|---|
| 4 | 0 | approved 1, violations 0, not admitted 2 |
| 5 | 1 | approved 1, violations 1, not admitted 1; research-app main is the witness at candidate `/2` |
| 6 | 1 | 1 `access_added`, 1 `new_violation` |
| 7 | 0, 0 | research-app is `explicit_deny`; diff has 1 `access_removed`, 1 `resolved_violation` |
| 8 | 0 | 1 persistent violation; exit 0 means no **new** violation, not compliance; use `check` |

## Edit and rerun

JSON edits need no rebuild. Keep the contract independent of the policy; it is
the intended boundary, not inferred from policy admission. `-Verify` reports
exit mismatches; text output also shows count-only changes.

- Add a `release` branch context to `deploy-app` in `inventory.json`: there are
  4 candidates, release is not admitted by the main-only broad policy, all
  exits stay the same, `-Verify` remains 0, and not-admitted counts rise by 1.
- Rename `research-app` to `research-lab` in `inventory.json`. Broad still
  admits its main branch, but the corrected policy's exact Deny no longer
  matches: step 7's corrected check exits 1 and broad-to-corrected reports a
  persistent violation while exiting 0. An exact Deny does not follow a rename;
  judge the corrected policy with `check`.
- Add `{"providerArn":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:demo-org/research-app:ref:refs/heads/main"}` to `contract.json`. Step 5 exits 0 with approved 2; step 6 exits 0 with 1 `access_added` but no new violation; step 7 exits 0 because approved-but-denied is not a violation (the contract is an upper bound); step 8 exits 0 with 0 persistent violations.
- Widen `policy-broad.json`'s sub pattern to
  `repo:demo-org/*:ref:refs/heads/*`. Step 5 exits 1 with 2 violations
  (feature/demo and research-app); step 6 exits 1 with 2 new violations;
  broad-to-corrected reports 2 resolved violations because
  `policy-corrected.json` is unchanged; broad-to-broad exits 0 with 2 persistent.

## Troubleshooting

- If PowerShell blocks the script, use `powershell -NoProfile -ExecutionPolicy Bypass -File ...` or `Set-ExecutionPolicy -Scope Process Bypass`; never change machine policy.
- Capture `$LASTEXITCODE` immediately after each native command. Windows PowerShell 5.1 `>` writes UTF-16; use the UTF-8-without-BOM generation pattern above.
- After editing `inventory.json`, rerun generation or the demo; otherwise `candidates.json` is stale. Exit 3 means usage, input, selection or binding error: read stderr; core CLI errors leave stdout empty.
- If `demo.sh` has CRLF, Git `core.autocrlf` may have converted it. `.gitattributes` pins `*.sh` to LF; re-checkout or convert line endings.
- If the binary is not found, build it, run the script from an unpacked archive root, or pass `-Exe PATH` / `--exe PATH`.

## Synthetic plan

`plan.json` is synthetic, not a Terraform export. From a source checkout, run:

```powershell
.\examples\playground\try.ps1 -Mode check-plan -Exe .\bin\ghostid.exe
```

Expected: exit 1, selected `aws_iam_role.demo`, `planned_arn_matched`, one
violation. After candidate generation, the direct macOS/Linux command is:

```sh
./bin/ghostid check-plan --plan examples/playground/plan.json --resource aws_iam_role.demo --contract examples/playground/contract.json --identities examples/playground/candidates.json --role arn:aws:iam::123456789012:role/demo-role --format text
```

For a genuine export, use `terraform show -json saved.tfplan`; see the
[Terraform plan adapter](../../docs/terraform-plans.md). The source-checkout
Terraform lab needs Terraform 1.16.5 and a provider mirror
(`lab/terraform/README.md`).

`try.ps1` remains available for a single custom run. Its parameters are
`-Mode`, `-Exe`, `-Inventory`, `-Contract`, `-Role`, `-Policy`,
`-BeforePolicy`, `-AfterPolicy`, `-Plan`, `-Resource`, and `-Format json|text`.

## Real inputs

GhostID analyzes supplied files; it does not discover repositories or AWS
accounts. See the [GhostID guide](../../docs/guide.md) and optional
[AWS](../../docs/aws-collection.md) and
[GitHub](../../docs/github-collection.md) collection protocols. Controlled
[OIDC/STS verification](../../docs/live-verification.md) is separate.

## Verification

`internal/evaluation`'s `TestPlaygroundDemos` exercises source-checkout and
archive layouts. Windows PowerShell 5.1 was used locally; PowerShell 7 and `sh` run in hosted CI after the branch is pushed. macOS is not verified.

## Interpretation

For `check`, exit 0 means no violations among supplied candidates, 1 means a
violation, 2 means indeterminate and 3 means an error. For `diff`, exit 0 means
no new violations (persistent findings may remain), 1 means new violations, 2
means indeterminate and 3 means an error. Use `check` for current compliance.

Every result is static and limited to supplied or generated candidates; it does not prove token issuance, workflow reachability, role assumption or resource access.
