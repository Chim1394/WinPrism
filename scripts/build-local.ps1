# 本机自用构建：把本机用户名路径与仓库路径从二进制里抹掉。
# 注意：Tauri 仍会把 crate 所在目录写进桌面版程序（不含用户名）。
# 产物仅供自己试用。官方发行包只使用 GitHub Actions 构建的那一份（见 docs/DEVELOPMENT.md 第 6 节）。
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$env:RUSTFLAGS = "-C target-feature=+crt-static --remap-path-prefix=$($env:USERPROFILE)=~ --remap-path-prefix=$repo=."
Push-Location $repo
try {
    cargo build --release --workspace
    Get-Item target\release\winprism.exe, target\release\winprism-gui.exe | Select-Object Name, Length
} finally {
    Pop-Location
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
}
