# Fetch the Npcap runtime DLLs next to devsim.exe (they are NOT committed to this repo).
# devsim.exe loads wpcap.dll + Packet.dll from its own directory at startup;
# if they are missing the process dies with 0xC0000135 (STATUS_DLL_NOT_FOUND).
param(
    [string]$Dest = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target_devsim\release')
)
$ErrorActionPreference = 'Stop'
$candidates = @(
    'C:\Windows\System32\Npcap',
    'C:\Windows\System32'
)
$wanted = @('wpcap.dll', 'Packet.dll')
if (-not (Test-Path $Dest)) { New-Item -ItemType Directory -Path $Dest -Force | Out-Null }
foreach ($name in $wanted) {
    $target = Join-Path $Dest $name
    if (Test-Path $target) { "[skip] $name already present"; continue }
    $src = $null
    foreach ($dir in $candidates) {
        $p = Join-Path $dir $name
        if (Test-Path $p) { $src = $p; break }
    }
    if ($null -eq $src) {
        Write-Warning "$name not found. Install Npcap (WinPcap API-compatible mode) from https://npcap.com/#download"
        continue
    }
    Copy-Item $src $target -Force
    "[ok] $name <- $src"
}
