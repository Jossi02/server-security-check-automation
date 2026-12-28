$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'windows/W-50.Parser.ps1')

$english = ConvertFrom-NetAccountsMaximumAge -Lines (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/net-accounts-en.txt'))
if ($english.Status -ne 'OK' -or $english.Age -ne 90) { throw 'English fixture failed.' }

$korean = ConvertFrom-NetAccountsMaximumAge -Lines (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/net-accounts-ko.txt'))
if ($korean.Status -ne 'OK' -or $null -ne $korean.Age -or $korean.Display -ne 'Unlimited') { throw 'Korean fixture failed.' }

$invalid = ConvertFrom-NetAccountsMaximumAge -Lines (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/net-accounts-invalid.txt'))
if ($invalid.Status -ne 'ERROR') { throw 'Invalid fixture must return ERROR.' }

$tokens = $null
$parseErrors = $null
$scriptAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'windows/W-50.ps1'), [ref]$tokens, [ref]$parseErrors
)
if ($parseErrors) { throw ($parseErrors -join "`n") }

$initialValues = $scriptAst.EndBlock.Statements | Where-Object {
    $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $_.Left.Extent.Text -in '$displayAge', '$remediatedAge'
}
$success = $scriptAst.Find({ param($node) $node.Extent.Text -ceq '$remediateStatus = ''PASS''' }, $true)
$resultAssignment = $scriptAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $node.Left.Extent.Text -ceq '$result'
}, $true)
if (-not $success -or -not $resultAssignment) { throw 'Could not find W-50 result assignments.' }

# Execute only the result-related assignments. The policy commands stay outside the fixture.
foreach ($statement in @($initialValues) + $success.Parent.Statements + $resultAssignment) {
    if ($statement -isnot [System.Management.Automation.Language.AssignmentStatementAst] -or
        $statement.Find({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        throw 'W-50 fixture must only evaluate command-free assignments.'
    }
}
$initialize = [scriptblock]::Create($initialValues.Extent.Text -join "`n")
$applySuccess = [scriptblock]::Create($success.Parent.Statements.Extent.Text -join "`n")
$buildResult = [scriptblock]::Create($resultAssignment.Extent.Text)

$overLimit = ConvertFrom-NetAccountsMaximumAge -Lines 'Maximum password age (days): 120'
if ($overLimit.Display -cne '120 days') { throw 'Expected an initial value of 120 days.' }
$failures = foreach ($scenario in 'PASS', 'SKIPPED', 'ERROR', 'MANUAL_REQUIRED', 'NOT_APPLICABLE') {
    $before = if ($scenario -eq 'NOT_APPLICABLE') { $english } else { $overLimit }
    $expectedDetect = if ($scenario -eq 'NOT_APPLICABLE') { 'PASS' } else { 'FAIL' }
    $record = & {
        . $initialize
        $displayAge = $before.Display
        $detectStatus = $expectedDetect
        $detectMessage = "Local maximum password age is $displayAge."
        $remediateStatus = $scenario
        $remediateMessage = ''
        $backupFile = 'N/A'
        $ts = '2026-01-01'
        if ($scenario -eq 'PASS') {
            $verified = $english
            . $applySuccess
        }
        . $buildResult
        $result | ConvertTo-Json -Depth 4 | ConvertFrom-Json
    }
    $detect = $record.results | Where-Object phase -eq 'detect'
    $remediate = $record.results | Where-Object phase -eq 'remediate'
    $expectedAge = if ($scenario -eq 'PASS') { '90 days' } else { $null }
    if ($detect.status -ne $expectedDetect -or $detect.value -ne $before.Display -or $detect.msg -notlike "*$($before.Display)*") {
        "$scenario must preserve the detection of $($before.Display). Actual: $($detect.value)."
    }
    if ($remediate.status -ne $scenario -or $null -eq $remediate.PSObject.Properties['value'] -or
        $expectedAge -cne $remediate.value) {
        "$scenario remediation has the wrong verified value. Actual: $($remediate.value)."
    }
}
if ($failures) { throw ($failures -join "`n") }

Write-Host 'PowerShell parser and result fixture tests passed.'
