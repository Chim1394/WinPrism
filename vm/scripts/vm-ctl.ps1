<#
.SYNOPSIS
    WinPrism VirtualBox API-style Automation Controller (vm-ctl.ps1)
    Keeps all VM disks, snapshots, and artifacts isolated inside the repository's vm\ folder.

.EXAMPLE
    .\vm\scripts\vm-ctl.ps1 -Action init -IsoPath ".\vm\images\Win11.iso"
    .\vm\scripts\vm-ctl.ps1 -Action snapshot -SnapshotName "01_Clean"
    .\vm\scripts\vm-ctl.ps1 -Action revert -SnapshotName "01_Clean"
    .\vm\scripts\vm-ctl.ps1 -Action run-audit -SnapshotName "02_Polluted"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("init", "status", "start", "start-headless", "stop", "poweroff", "snapshot", "revert", "copy-in", "copy-out", "exec", "run-audit")]
    [string]$Action,

    [ValidateSet("win11", "win10")]
    [string]$Profile = "win11",

    [string]$SnapshotName = "",
    [string]$IsoPath = "",
    [string]$LocalPath = "",
    [string]$GuestPath = "",
    [string]$Exe = "",
    [string[]]$ExecArgs = @(),
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$VmRoot = Join-Path $RepoRoot "vm"
$MachinesDir = Join-Path $VmRoot "machines"
$OutputDir = Join-Path $VmRoot "output"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $localCfg = Join-Path $VmRoot "vm.config.json"
    $exampleCfg = Join-Path $VmRoot "vm.config.example.json"
    $ConfigPath = if (Test-Path $localCfg) { $localCfg } else { $exampleCfg }
}

$rootCfg = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json
$cfg = $rootCfg.profiles.$Profile
if (-not $cfg) { throw "Profile '$Profile' not found in $ConfigPath" }
$VmName = $cfg.vmName

$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $VBoxManage)) {
    $cmd = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
    if ($cmd) { $VBoxManage = $cmd.Source }
    else { throw "VBoxManage.exe not found. Please install Oracle VirtualBox." }
}

function Invoke-VBox {
    param([string[]]$Arguments)
    Write-Host "[VBox] VBoxManage $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $VBoxManage @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage exited with code $LASTEXITCODE"
    }
}

function Get-VmState {
    $info = & $VBoxManage showvminfo $VmName --machinereadable 2>$null
    if ($LASTEXITCODE -ne 0) { return "missing" }
    $line = $info | Where-Object { $_ -like 'VMState=*' } | Select-Object -First 1
    if ($line) { return ($line -replace 'VMState="?(.*?)"?$', '$1') }
    return "unknown"
}

function Wait-GuestReady {
    param([int]$TimeoutSec = 120)
    Write-Host "[WinPrism-VM] Waiting for Guest Additions to become ready (timeout: ${TimeoutSec}s)..." -ForegroundColor Cyan
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        & $VBoxManage guestcontrol $VmName run `
            --username $cfg.guestUser --password $cfg.guestPass `
            --exe "C:\Windows\System32\cmd.exe" -- /c "echo ready" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[WinPrism-VM] Guest Additions ready." -ForegroundColor Green
            return
        }
        Start-Sleep -Seconds 3
    }
    throw "Timed out waiting for VirtualBox Guest Additions. Ensure Guest Additions are installed inside the VM."
}

switch ($Action) {
    "init" {
        New-Item -ItemType Directory -Force -Path $MachinesDir, (Join-Path $VmRoot "images"), (Join-Path $VmRoot "samples"), $OutputDir | Out-Null

        if ((Get-VmState) -ne "missing") {
            throw "VM '$VmName' already exists. Remove it first or change vmName in vm.config.json."
        }

        $diskPath = Join-Path $MachinesDir "$VmName\$VmName.vdi"
        Invoke-VBox @("createvm", "--name", $VmName, "--ostype", $cfg.osType, "--basefolder", $MachinesDir, "--register")
        Invoke-VBox @("modifyvm", $VmName, "--memory", "$($cfg.memoryMB)", "--cpus", "$($cfg.cpus)", "--vram", "$($cfg.vramMB)", "--graphicscontroller", "vboxsvga", "--firmware", "efi", "--tpm-type", "2.0", "--nic1", "nat", "--clipboard-mode", "bidirectional")
        Invoke-VBox @("createmedium", "disk", "--filename", $diskPath, "--size", "$($cfg.diskSizeMB)", "--format", "VDI", "--variant", "Standard")
        Invoke-VBox @("storagectl", $VmName, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", "2")
        Invoke-VBox @("storageattach", $VmName, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "hdd", "--medium", $diskPath)

        if (-not [string]::IsNullOrWhiteSpace($IsoPath)) {
            if (-not (Test-Path $IsoPath)) { throw "ISO not found: $IsoPath" }
            Invoke-VBox @("storageattach", $VmName, "--storagectl", "SATA", "--port", "1", "--device", "0", "--type", "dvddrive", "--medium", (Resolve-Path $IsoPath).Path)
        }

        Write-Host "[WinPrism-VM] VM '$VmName' created inside $MachinesDir." -ForegroundColor Green
        Write-Host "Next: run '.\vm\scripts\vm-ctl.ps1 -Action start' to install Windows & VirtualBox Guest Additions, then take snapshot '01_Clean'." -ForegroundColor Yellow
    }

    "status" {
        $state = Get-VmState
        Write-Host "VM Name : $VmName"
        Write-Host "State   : $state"
        if ($state -ne "missing") {
            Write-Host "`nSnapshots:"
            & $VBoxManage snapshot $VmName list
        }
    }

    "start" {
        Invoke-VBox @("startvm", $VmName, "--type", "gui")
    }

    "start-headless" {
        Invoke-VBox @("startvm", $VmName, "--type", "headless")
    }

    "stop" {
        Invoke-VBox @("controlvm", $VmName, "acpipowerbutton")
    }

    "poweroff" {
        if ((Get-VmState) -eq "running") {
            Invoke-VBox @("controlvm", $VmName, "poweroff")
        }
    }

    "snapshot" {
        $name = if ($SnapshotName) { $SnapshotName } else { $cfg.cleanSnapshot }
        Invoke-VBox @("snapshot", $VmName, "take", $name, "--description", "Created by WinPrism vm-ctl on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    }

    "revert" {
        $name = if ($SnapshotName) { $SnapshotName } else { $cfg.cleanSnapshot }
        if ((Get-VmState) -eq "running") {
            Invoke-VBox @("controlvm", $VmName, "poweroff")
            Start-Sleep -Seconds 2
        }
        Invoke-VBox @("snapshot", $VmName, "restore", $name)
        Write-Host "[WinPrism-VM] Reverted '$VmName' to snapshot '$name'." -ForegroundColor Green
    }

    "copy-in" {
        if (-not $LocalPath -or -not $GuestPath) { throw "Specify -LocalPath and -GuestPath." }
        Invoke-VBox @("guestcontrol", $VmName, "copyto", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--target-directory", $GuestPath, (Resolve-Path $LocalPath).Path)
    }

    "copy-out" {
        if (-not $GuestPath -or -not $LocalPath) { throw "Specify -GuestPath and -LocalPath." }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LocalPath) | Out-Null
        Invoke-VBox @("guestcontrol", $VmName, "copyfrom", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--target-directory", $LocalPath, $GuestPath)
    }

    "exec" {
        if (-not $Exe) { throw "Specify -Exe." }
        $argsList = @("guestcontrol", $VmName, "run", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--exe", $Exe, "--") + $ExecArgs
        Invoke-VBox $argsList
    }

    "run-audit" {
        $snap = if ($SnapshotName) { $SnapshotName } else { $cfg.cleanSnapshot }
        $binPath = Join-Path $RepoRoot "target\release\winprism.exe"
        if (-not (Test-Path $binPath)) {
            $binPath = Join-Path $RepoRoot "target\debug\winprism.exe"
        }
        if (-not (Test-Path $binPath)) {
            throw "winprism.exe not found in target/. Build it first with cargo build."
        }

        $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
        $runOut = Join-Path $OutputDir "audit_${snap}_${stamp}"
        New-Item -ItemType Directory -Force -Path $runOut | Out-Null

        if ((Get-VmState) -eq "running") {
            Invoke-VBox @("controlvm", $VmName, "poweroff")
            Start-Sleep -Seconds 2
        }
        Invoke-VBox @("snapshot", $VmName, "restore", $snap)
        Invoke-VBox @("startvm", $VmName, "--type", "headless")
        Wait-GuestReady -TimeoutSec 120

        $guestDir = $cfg.guestWorkDir
        Invoke-VBox @("guestcontrol", $VmName, "mkdir", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--parents", $guestDir)
        Invoke-VBox @("guestcontrol", $VmName, "copyto", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--target-directory", "$guestDir\winprism.exe", $binPath)

        Invoke-VBox @("guestcontrol", $VmName, "run", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--exe", "$guestDir\winprism.exe", "--", "scan", "--html", "$guestDir\report.html", "--json", "$guestDir\report.json")

        Invoke-VBox @("guestcontrol", $VmName, "copyfrom", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--target-directory", (Join-Path $runOut "report.html"), "$guestDir\report.html")
        Invoke-VBox @("guestcontrol", $VmName, "copyfrom", "--username", $cfg.guestUser, "--password", $cfg.guestPass, "--target-directory", (Join-Path $runOut "report.json"), "$guestDir\report.json")

        Invoke-VBox @("controlvm", $VmName, "poweroff")
        Write-Host "[WinPrism-VM] Automated audit complete! Reports saved to: $runOut" -ForegroundColor Green
    }
}
