# NetHub 长跑采样：进程内存/句柄/线程 + 引擎自报的两张表
#
# 为什么要它：客户机是"装一次连跑几个月"的用法，而我们**从来没验证过**它住不住。
# 代码里 dnsmap 有 TTL 摘除、连接表有上限、假 IP 池有 Sweep —— 都是"设计上应该不涨"，
# 但那是推理，不是数据。这个脚本只做一件事：按固定间隔把数落成 CSV，让"住不住"变成可看的趋势。
#
# 跑法（**不需要管理员**；故意不自我提权 —— 见 accept.ps1 里那段解释）：
#   pwsh -NoProfile -File ./tools/memwatch.ps1                 # 每 60s 采一次，一直采
#   pwsh -NoProfile -File ./tools/memwatch.ps1 -Every 30 -Samples 20
# 输出：run/memwatch.csv（追加写；重启过就多一行 note=RESTART，不会把两次运行混成一条趋势）
#
# 读法（判断"有没有泄漏"）：
#   看**同一个 pid 段内**的 workMB/privMB/handles/threads 是否呈单调上升 ——
#   .NET/Go 的运行时有自己的堆策略，小幅锯齿正常；**斜率恒正且不回头**才是泄漏。
#   再看 names（名字表）与 fake（假 IP 池）：这两张表按 TTL/容量有界，不该随连接数一直爬。
param(
    [int]$Every = 60,      # 采样间隔（秒）
    [int]$Samples = 0,     # 采多少次；0 = 一直采
    [string]$Out = ''      # 输出 CSV；默认 run/memwatch.csv
)

$ErrorActionPreference = 'Continue'
$OutputEncoding = [Text.Encoding]::UTF8
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$root = Split-Path -Parent $PSScriptRoot
$run = Join-Path $root 'run'
$logFile = Join-Path $run 'logs\nethub.log'
if (-not $Out) { $Out = Join-Path $run 'memwatch.csv' }

function Header { 'time,pid,uptime_s,workMB,privMB,handles,threads,cpu_s,total,active,names,fake_used,fake_cap,note,ui_pid,ui_workMB,ui_privMB,wv_count,wv_workMB,wv_privMB' }
if (-not (Test-Path $Out)) { Header | Set-Content $Out -Encoding UTF8 }

# 引擎每 5 分钟写一行 `stats: total=.. active=.. names=.. fake=../..`；
# 从日志尾部找**最后一条**（日志会轮转，所以只读尾部几千行）。
#
# 注意：stats 行归 **verbose** 档（它是仪表盘快照，不是“刚发生了什么事”，见 logbus.Level）。
# 所以采样前要把档位切到 verbose，退出时改回去 —— 否则 normal 档下这个脚本会“在跑但一条数据都没有”。
$cfgFile = Join-Path $run 'config.yaml'
$restoreLevel = $null
function Get-LogLevel {
    if (-not (Test-Path $cfgFile)) { return 'normal' }
    $m = Select-String -Path $cfgFile -Pattern '^\s*log_level:\s*(\S+)' -Encoding UTF8 | Select-Object -First 1
    if ($m) { return $m.Matches[0].Groups[1].Value.Trim() }
    return 'normal'
}
function Set-LogLevel([string]$lv) {
    if (-not (Test-Path $cfgFile)) { return }
    $raw = [IO.File]::ReadAllText($cfgFile)
    $new = [regex]::Replace($raw, '(?m)^(\s*log_level:\s*)\S+', "`${1}$lv")
    # 不用 Set-Content（PS5 会写 BOM，yaml 那边就得额外兼容）：直接写无 BOM 的 UTF8
    [IO.File]::WriteAllText($cfgFile, $new, (New-Object Text.UTF8Encoding $false))
}
$curLevel = Get-LogLevel
if ($curLevel -eq 'normal') {
    $restoreLevel = 'normal'
    Set-LogLevel 'verbose'
    Write-Host '日志档位已临时切到 verbose（stats 行只在 verbose 档写），退出时切回 normal' -ForegroundColor Yellow
} elseif ($curLevel -ne 'verbose') {
    Write-Host "日志档位是 $curLevel（比 verbose 更详细），不动它" -ForegroundColor DarkGray
}
function LastStats {
    if (-not (Test-Path $logFile)) { return $null }
    $tail = Get-Content $logFile -Tail 3000 -Encoding UTF8 -ErrorAction SilentlyContinue
    for ($i = $tail.Count - 1; $i -ge 0; $i--) {
        if ($tail[$i] -match 'stats: total=(\d+) new=(\d+) active=(\d+)(?: names=(\d+) fake=(\d+)/(\d+))?') {
            return @{
                total = [int]$Matches[1]; active = [int]$Matches[3]
                names = if ($Matches[4]) { [int]$Matches[4] } else { -1 }
                fake  = if ($Matches[5]) { [int]$Matches[5] } else { -1 }
                cap   = if ($Matches[6]) { [int]$Matches[6] } else { -1 }
            }
        }
    }
    return $null
}

# 每轮一次进程快照，把 nethub 与 msedgewebview2 的归属算清。
#
# 为什么不能靠命令行：实测 Get-CimInstance 读不到 nethub 的 CommandLine（全空），
# 所以不能用 "-frontend" 区分引擎与界面。改用父进程链上溯：界面宿主一定挂着
# msedgewebview2 子孙（浏览器/GPU/renderer/utility），引擎没有。于是
#   uiPid     = 某个 msedgewebview2 沿父链第一个撞到的 nethub（界面宿主）
#   wvPids    = 归到界面的全部 msedgewebview2 进程
#   enginePid = 剩下的那个 nethub（引擎）
# 现场同机可能还有别的 WebView2 程序（它们的父链上撞不到 nethub），自然被排除。
function Get-TreeSnapshot {
    $all = Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name -ErrorAction SilentlyContinue
    if (-not $all) { return $null }
    $byPid = @{}
    foreach ($q in $all) { $byPid[[int]$q.ProcessId] = $q }
    $nethubs = @($all | Where-Object { $_.Name -eq 'nethub.exe' } | ForEach-Object { [int]$_.ProcessId })
    $uiPid = 0
    $wvPids = New-Object System.Collections.Generic.List[int]
    foreach ($wv in ($all | Where-Object { $_.Name -eq 'msedgewebview2.exe' })) {
        $cur = [int]$wv.ProcessId
        $guard = 0
        while ($cur -ne 0 -and $byPid.ContainsKey($cur) -and $guard -lt 64) {
            $pp = $byPid[$cur]
            if ($pp.Name -eq 'nethub.exe') { $uiPid = $cur; $wvPids.Add([int]$wv.ProcessId); break }
            $cur = [int]$pp.ParentProcessId
            $guard++
        }
    }
    $enginePid = 0
    foreach ($np in $nethubs) { if ($np -ne $uiPid) { $enginePid = $np; break } }
    if ($enginePid -eq 0 -and $nethubs.Count -gt 0) { $enginePid = $nethubs[0] }
    return @{ enginePid = $enginePid; uiPid = $uiPid; wvPids = @($wvPids) }
}

# try/finally：Ctrl+C 中止也要把档位改回去（否则这台机器的日志就一直停在 verbose 了）
try {
$prevPid = 0
$n = 0
while ($true) {
    $n++
    $snap = Get-TreeSnapshot
    $enginePid = if ($snap) { [int]$snap.enginePid } else { 0 }
    $p = if ($enginePid -ne 0) { Get-Process -Id $enginePid -ErrorAction SilentlyContinue } else { $null }

    # 界面进程树（宿主 + msedgewebview2 子进程）——量的是“托盘态到底占多少”，所以单独记，
    # 不和引擎那几列混。ui_* 是宿主本身，wv_* 是它下面那串浏览器进程的合计。
    $uiPid = if ($snap) { [int]$snap.uiPid } else { 0 }
    $uiWork = -1; $uiPriv = -1; $wvCount = 0; $wvWork = -1; $wvPriv = -1
    if ($uiPid -ne 0) {
        $uiProc = Get-Process -Id $uiPid -ErrorAction SilentlyContinue
        if ($uiProc) {
            $uiWork = [math]::Round($uiProc.WorkingSet64 / 1MB, 1)
            $uiPriv = [math]::Round($uiProc.PrivateMemorySize64 / 1MB, 1)
        }
        if ($snap.wvPids.Count -gt 0) {
            $wv = @(Get-Process -Id $snap.wvPids -ErrorAction SilentlyContinue)
            $wvCount = $wv.Count
            if ($wvCount -gt 0) {
                $wvWork = [math]::Round((($wv | Measure-Object WorkingSet64 -Sum).Sum) / 1MB, 1)
                $wvPriv = [math]::Round((($wv | Measure-Object PrivateMemorySize64 -Sum).Sum) / 1MB, 1)
            }
        }
    }
    $uiCols = @($uiPid, $uiWork, $uiPriv, $wvCount, $wvWork, $wvPriv)

    if ($p) {
        $note = ''
        if ($prevPid -ne 0 -and $p.Id -ne $prevPid) { $note = 'RESTART' }
        elseif ($prevPid -eq 0) { $note = 'attach' }
        $prevPid = $p.Id
        $up = 0
        try { $up = [int]((Get-Date) - $p.StartTime).TotalSeconds } catch {}
        $st = LastStats
        $row = (@(
            (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
            $p.Id, $up,
            [math]::Round($p.WorkingSet64 / 1MB, 1),
            [math]::Round($p.PrivateMemorySize64 / 1MB, 1),
            $p.HandleCount, $p.Threads.Count,
            [math]::Round($p.TotalProcessorTime.TotalSeconds, 1),
            $(if ($st) { $st.total } else { -1 }),
            $(if ($st) { $st.active } else { -1 }),
            $(if ($st) { $st.names } else { -1 }),
            $(if ($st) { $st.fake } else { -1 }),
            $(if ($st) { $st.cap } else { -1 }),
            $note
        ) + $uiCols) -join ','
    } else {
        $prevPid = 0
        $row = (@((Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), 0, 0, 0, 0, 0, 0, 0, -1, -1, -1, -1, -1, 'NOPROC') + $uiCols) -join ','
    }
    Add-Content $Out $row -Encoding UTF8

    if ($Samples -gt 0 -and $n -ge $Samples) { break }
    Start-Sleep -Seconds $Every
}
} finally {
    if ($null -ne $restoreLevel) {
        Set-LogLevel $restoreLevel
        Write-Host "日志档位已切回 $restoreLevel（配置已热生效，不用重启）" -ForegroundColor DarkGray
    }
}
