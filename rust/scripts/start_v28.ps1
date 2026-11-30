# 252-device launcher (typical bench load) — native profile (Npcap required; run scripts/fetch_npcap_dlls.ps1 once).
# Override with: .\start_252.ps1 -Nic "your NIC" -Mac 58-47-CA-7D-43-67
param(
    [string]$Nic = "Intel(R) Ethernet Controller I226-V",
    [string]$Mac = "58-47-CA-7D-43-67"
)
$ErrorActionPreference = 'Stop'
$rustRoot = Split-Path -Parent $PSScriptRoot              # ...\rust
$Exe = Join-Path $rustRoot 'target_devsim\release\devsim.exe'
if (-not (Test-Path $Exe)) { $Exe = Join-Path $rustRoot 'target\release\devsim.exe' }
if (-not (Test-Path $Exe)) { throw "devsim.exe not found — build first: cargo build -p devsim-engine --features native --release" }
$ArgsString = 'serve --native --nic "' + $Nic + '" --mac ' + $Mac + ' --devices 252 --rate 150'
& (Join-Path $PSScriptRoot 'run_guarded.ps1') -Exe $Exe -ArgsString $ArgsString
