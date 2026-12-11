# Isolated VirtualBox Testing (`vm/`)

All heavy artifacts (`vm/images/`, `vm/machines/`, `vm/samples/`, `vm/output/`) are strictly excluded via `.gitignore` so the repository stays tiny and clean.

## Quick Setup (Windows Home Compatible via Oracle VirtualBox)

1. Download a Windows 10/11 ISO and place it in `vm/images/` (e.g. `vm\images\Win11.iso`).
2. Copy `vm/vm.config.example.json` to `vm/vm.config.json` (customize guest username/password if desired).
3. Initialize the isolated VM inside this project folder:
   ```powershell
   .\vm\scripts\vm-ctl.ps1 -Action init -IsoPath ".\vm\images\Win11.iso"
   .\vm\scripts\vm-ctl.ps1 -Action start
   ```
4. Inside the VM: finish Windows install with local account matching `vm.config.json`, install **VirtualBox Guest Additions** (`Devices -> Insert Guest Additions CD image`), then shut down.
5. Take your clean baseline snapshot:
   ```powershell
   .\vm\scripts\vm-ctl.ps1 -Action snapshot -SnapshotName "01_Clean"
   ```

## Fully Automated API-Style Testing Workflow

Once `01_Clean` snapshots exist, run headless end-to-end audits with one command:

```powershell
.\vm\scripts\vm-ctl.ps1 -Action run-audit -SnapshotName "01_Clean"
```

This automatically reverts the snapshot, boots headless, pushes `winprism.exe`, runs a read-only scan, pulls `report.html` + `report.json` to `vm/output/`, and powers off the VM.

To diff before/after installing a test application:
```powershell
.\vm\scripts\guest-diff.ps1 -BeforeJson .\vm\output\before.json -AfterJson .\vm\output\after.json
```
