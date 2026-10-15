# GhostID offline walkthrough (Windows PowerShell 5.1 and PowerShell 7).
# Uses the editable files beside this script; no account, token or network.
# If script execution is blocked, run it for this process only:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\examples\playground\demo.ps1
param(
    [string]$Exe = '',
    [switch]$Verify
)

$ErrorActionPreference = 'Continue'
$PSNativeCommandUseErrorActionPreference = $false
$here = $PSScriptRoot
$suffix = ''
if ([Environment]::OSVersion.Platform -eq 'Win32NT') { $suffix = '.exe' }

if (-not $Exe) {
    foreach ($candidate in @([IO.Path]::Combine($here, '..', '..', 'bin', "ghostid$suffix"), [IO.Path]::Combine($here, '..', '..', "ghostid$suffix"))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $Exe = $candidate; break }
    }
}
if (-not $Exe -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
    [Console]::Error.WriteLine('ghostid executable not found. From the repository root run "go build -o bin/ghostid.exe ./cmd/ghostid", run this script inside an unpacked release archive, or pass -Exe PATH.')
    exit 3
}
$Exe = (Resolve-Path -LiteralPath $Exe).Path

$contract = Join-Path $here 'contract.json'
$role = (Get-Content -LiteralPath $contract -Raw -Encoding UTF8 | ConvertFrom-Json).roleArn
if (-not $role) {
    [Console]::Error.WriteLine('contract.json must contain roleArn.')
    exit 3
}

$script:rows = @()
$script:mismatch = $false

function Invoke-Step([string]$Step, [string]$Title, [int]$Expected, [string[]]$Arguments) {
    Write-Output ''
    Write-Output "=== Step $Step. $Title"
    Write-Output ('> ghostid ' + ($Arguments -join ' '))
    & $Exe @Arguments
    $code = $LASTEXITCODE
    Write-Output "-> exit $code (unmodified example expects $Expected)"
    $script:rows += "  step ${Step}: exit $code (expected $Expected)  $Title"
    if ($code -eq 3) {
        [Console]::Error.WriteLine('GhostID reported an input or usage error; stopping.')
        exit 3
    }
    if ($code -ne $Expected) { $script:mismatch = $true }
}

Push-Location -LiteralPath $here
try {
    Write-Output "=== Step 1. Executable: $Exe"
    Write-Output ''
    Write-Output '=== Step 2. Independent approval list (contract.json): only these exact identities are approved'
    Get-Content -LiteralPath 'contract.json' -Raw -Encoding UTF8
    Write-Output '=== Step 2. Editable inventory (inventory.json): which repositories and contexts to probe'
    Get-Content -LiteralPath 'inventory.json' -Raw -Encoding UTF8

    Write-Output '=== Step 3. Generate candidate identities once (saved as candidates.json, reused by every later step)'
    # Raw stdout bytes are saved unchanged, so no console code page or UTF-16 redirection is involved.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = 'generate --inventory inventory.json'
    $psi.WorkingDirectory = $here
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    $buffer = New-Object System.IO.MemoryStream
    $process.StandardOutput.BaseStream.CopyTo($buffer)
    $process.WaitForExit()
    $generateExit = $process.ExitCode
    if ($generateExit -ne 0) {
        [Console]::Error.WriteLine("Generation failed with exit $generateExit; no candidates were written.")
        exit 3
    }
    $temporary = Join-Path $here 'candidates.json.tmp'
    [IO.File]::WriteAllBytes($temporary, $buffer.ToArray())
    Move-Item -LiteralPath $temporary -Destination (Join-Path $here 'candidates.json') -Force
    Get-Content -LiteralPath 'candidates.json' -Raw -Encoding UTF8

    $common = @('--contract', 'contract.json', '--identities', 'candidates.json', '--role', $role, '--format', 'text')
    Invoke-Step '4' 'Narrow trust: no supplied candidate violates the approval list' 0 (@('check', '--policy', 'policy-narrow.json') + $common)
    Invoke-Step '5' 'Broad trust: an unapproved repository is admitted (concrete counterexample)' 1 (@('check', '--policy', 'policy-broad.json') + $common)
    Invoke-Step '6' 'Compare narrow -> broad: the change introduces a new violation' 1 (@('diff', '--before-policy', 'policy-narrow.json', '--after-policy', 'policy-broad.json') + $common)
    Invoke-Step '7a' 'Corrected trust: the supplied Deny removes the unapproved identity' 0 (@('check', '--policy', 'policy-corrected.json') + $common)
    Invoke-Step '7b' 'Compare broad -> corrected: the violation is resolved' 0 (@('diff', '--before-policy', 'policy-broad.json', '--after-policy', 'policy-corrected.json') + $common)
    Invoke-Step '8' 'Compare broad -> broad: exit 0 means no NEW violation, yet one persistent violation remains' 0 (@('diff', '--before-policy', 'policy-broad.json', '--after-policy', 'policy-broad.json') + $common)
    Write-Output 'Note: step 5 still reports the broad policy''s existing violation; use check, not diff, to judge current compliance.'
} finally {
    Pop-Location
}

Write-Output ''
Write-Output 'Summary (static, finite-candidate results; not proof of token issuance or AWS access):'
$script:rows | ForEach-Object { Write-Output $_ }
if ($script:mismatch) {
    Write-Output 'Some exits differ from the unmodified example. That is expected after editing the JSON files.'
    if ($Verify) { exit 1 }
}
exit 0
