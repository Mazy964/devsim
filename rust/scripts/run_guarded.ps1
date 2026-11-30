# t13 军规④：监督进程 —— 记录退出码 + stderr/stdout 重定向 + 心跳超时报告。
# 用法: .\scripts\run_guarded.ps1 -Exe target_devsim\release\devsim.exe -ArgsString 'serve --native --nic WLAN ...'
param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [string]$ArgsString = "",
    [int]$TimeoutSec = 7200
)
$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$outLog = "guard_${stamp}_stdout.log"
$errLog = "guard_${stamp}_stderr.log"
$sumLog = "guard_${stamp}_summary.txt"
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $Exe -ArgumentList $ArgsString `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog `
    -NoNewWindow -PassThru
Write-Output "[run_guarded] pid=$($p.Id) started $stamp"
$timedOut = $false
while (-not $p.HasExited) {
    if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) {
        $timedOut = $true
        $p.Kill()
        break
    }
    Start-Sleep -Seconds 5
}
$sw.Stop()
$exit = if ($timedOut) { 'TIMEOUT_KILLED' } else { '0x{0:X}' -f $p.ExitCode }
@"
exe=$Exe
args=$ArgsString
start=$stamp
exit=$exit
elapsed_sec=$([int]$sw.Elapsed.TotalSeconds)
crashdump_hint=check C:\CrashDumps for cm941_av_*
"@ | Set-Content $sumLog
Write-Output (Get-Content $sumLog | Out-String)
