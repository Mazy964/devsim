# release_devsim.ps1 - devsim 发布构建（固定带 native feature，t62）
# 用法:  powershell -ExecutionPolicy Bypass -File scripts\release_devsim.ps1 [-TargetDir target\t62]
param(
    [string]$TargetDir = 'target\t62'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location (Join-Path $root 'rust')
try {
    Write-Host '[1/3] cargo test --workspace --lib'
    cargo test --workspace --lib --target-dir $TargetDir
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
    Write-Host '[2/3] cargo build --release --features native   (native 必须带，否则实网一启动就报错)'
    cargo build --release --features native --target-dir $TargetDir
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }
    $exe = Join-Path $TargetDir 'release\devsim.exe'
    $h = (Get-FileHash $exe -Algorithm MD5).Hash
    $len = (Get-Item $exe).Length
    Write-Host "[3/3] $exe  $len B  md5=$h"
    Write-Host '自检: devsim.exe serve --native --nic <bogus> --mac 02:00:00:00:00:01 应出现 open native failed（说明 native 已编入）'
} finally { Pop-Location }