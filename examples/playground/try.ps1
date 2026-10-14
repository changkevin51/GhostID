param(
    [ValidateSet('check', 'diff', 'check-plan')]
    [string]$Mode = 'check',
    [string]$Exe = '.\bin\ghostid.exe',
    [string]$Inventory = '',
    [string]$Contract = '',
    [string]$Role = '',
    [string]$Policy = '',
    [string]$BeforePolicy = '',
    [string]$AfterPolicy = '',
    [string]$Plan = '',
    [string]$Resource = 'aws_iam_role.demo',
    [ValidateSet('json', 'text')]
    [string]$Format = 'text'
)

$ErrorActionPreference = 'Stop'
$prev = [Console]::OutputEncoding
$code = 3

try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $bin = (Resolve-Path -LiteralPath $Exe).Path
    if (-not $Inventory) { $Inventory = Join-Path $PSScriptRoot 'inventory.json' }
    if (-not $Contract) { $Contract = Join-Path $PSScriptRoot 'contract.json' }
    if (-not $Policy) { $Policy = Join-Path $PSScriptRoot 'policy-narrow.json' }
    if (-not $BeforePolicy) { $BeforePolicy = Join-Path $PSScriptRoot 'policy-narrow.json' }
    if (-not $AfterPolicy) { $AfterPolicy = Join-Path $PSScriptRoot 'policy-broad.json' }
    if (-not $Plan) { $Plan = Join-Path $PSScriptRoot 'plan.json' }
    if (-not $Role) {
        $Role = (Get-Content -LiteralPath $Contract -Raw -Encoding UTF8 | ConvertFrom-Json).roleArn
    }
    if (-not $Role) { throw 'The contract must contain roleArn.' }

    $json = & $bin generate --inventory $Inventory
    $gen = $LASTEXITCODE
    if ($gen -ne 0) { throw "Generation failed: exit $gen" }
    $candidates = Join-Path $PSScriptRoot 'candidates.json'
    [IO.File]::WriteAllText($candidates, ($json -join "`n") + "`n", [Text.UTF8Encoding]::new($false))

    $cmd = @($Mode)
    switch ($Mode) {
        'check' { $cmd += @('--policy', $Policy) }
        'diff' { $cmd += @('--before-policy', $BeforePolicy, '--after-policy', $AfterPolicy) }
        'check-plan' { $cmd += @('--plan', $Plan, '--resource', $Resource) }
    }
    $cmd += @('--contract', $Contract, '--identities', $candidates, '--role', $Role, '--format', $Format)
    $ErrorActionPreference = 'Continue'
    & $bin @cmd
    $code = $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    $code = 3
} finally {
    [Console]::OutputEncoding = $prev
}

exit $code
