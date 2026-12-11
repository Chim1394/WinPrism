<#
.SYNOPSIS
    Compare two WinPrism JSON audit snapshots (e.g. before vs after installing a test app in VM)
    to pinpoint every exact startup, service, scheduled task, hosts, or firewall change introduced.
#>
param(
    [Parameter(Mandatory = $true)] [string]$BeforeJson,
    [Parameter(Mandatory = $true)] [string]$AfterJson,
    [string]$OutPath = ""
)

$before = Get-Content -Raw -Path $BeforeJson | ConvertFrom-Json
$after = Get-Content -Raw -Path $AfterJson | ConvertFrom-Json

function Flatten-Changes($report) {
    $map = @{}
    foreach ($g in $report.groups) {
        foreach ($c in $g.changes) {
            $key = "$($c.category)|$($c.location)|$($c.name)"
            $map[$key] = [PSCustomObject]@{
                Group       = $g.display_name
                Publisher   = $g.publisher
                Category    = $c.category
                Name        = $c.name
                Location    = $c.location
                TargetPath  = $c.target_path
                Detail      = $c.detail
            }
        }
    }
    return $map
}

$bMap = Flatten-Changes $before
$aMap = Flatten-Changes $after

$added = foreach ($k in $aMap.Keys) { if (-not $bMap.ContainsKey($k)) { $aMap[$k] } }
$removed = foreach ($k in $bMap.Keys) { if (-not $aMap.ContainsKey($k)) { $bMap[$k] } }

$result = [PSCustomObject]@{
    ComparedAt   = (Get-Date).ToString("o")
    AddedCount   = @($added).Count
    RemovedCount = @($removed).Count
    Added        = @($added)
    Removed      = @($removed)
}

Write-Host "=== WinPrism Snapshot Diff ===" -ForegroundColor Cyan
Write-Host "Added changes   : $($result.AddedCount)" -ForegroundColor Yellow
Write-Host "Removed changes : $($result.RemovedCount)" -ForegroundColor Green

foreach ($item in $result.Added) {
    Write-Host "  [+] [$($item.Category)] $($item.Group) :: $($item.Name) -> $($item.TargetPath)"
}

if ($OutPath) {
    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $OutPath -Encoding utf8
    Write-Host "Diff saved to: $OutPath" -ForegroundColor Green
}
