param(
    [int]$Samples = 10,
    [int]$IntervalSec = 1,
    [switch]$Json
)

$ErrorActionPreference = 'SilentlyContinue'
$cores = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty NumberOfLogicalProcessors)

$renderer = Get-CimInstance Win32_Process -Filter "Name='Antigravity.exe'" |
    Where-Object { $_.CommandLine -like '*--type=renderer*' } |
    ForEach-Object {
        $p = Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue
        if ($p) { [PSCustomObject]@{ Id = $p.Id; Private = $p.PrivateMemorySize64 } }
    } | Sort-Object Private -Descending | Select-Object -First 1

$gpuProc = Get-CimInstance Win32_Process -Filter "Name='Antigravity.exe'" |
    Where-Object { $_.CommandLine -like '*--type=gpu-process*' } |
    Select-Object -First 1

$nodeProc = Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
    Where-Object { $_.CommandLine -like '*local/run.mjs*' -or $_.CommandLine -like '*local\run.mjs*' } |
    Select-Object -First 1

$rId = if ($renderer) { $renderer.Id } else { 0 }
$gId = if ($gpuProc) { $gpuProc.ProcessId } else { 0 }
$nId = if ($nodeProc) { $nodeProc.ProcessId } else { 0 }

$prevR = if ($rId) { (Get-Process -Id $rId).TotalProcessorTime } else { $null }
$prevG = if ($gId) { (Get-Process -Id $gId).TotalProcessorTime } else { $null }
$prevN = if ($nId) { (Get-Process -Id $nId).TotalProcessorTime } else { $null }
$prevT = Get-Date
$null = Get-Counter '\Processor(_Total)\% Processor Time'

$rows = @()
for ($i = 1; $i -le $Samples; $i++) {
    Start-Sleep -Seconds $IntervalSec
    $now = Get-Date
    $dt = [Math]::Max(0.001, ($now - $prevT).TotalSeconds)
    $prevT = $now

    $sysCpu = 0.0
    $c = Get-Counter '\Processor(_Total)\% Processor Time'
    if ($c) { $sysCpu = $c.CounterSamples[0].CookedValue }

    $gpu3d = 0.0
    $g = Get-Counter '\GPU Engine(*engtype_3D*)\Utilization Percentage'
    if ($g) { $gpu3d = ($g.CounterSamples | Measure-Object CookedValue -Sum).Sum }

    $rCore = 0.0; $rTot = 0.0; $rWs = 0.0; $rPriv = 0.0
    if ($rId) {
        $rp = Get-Process -Id $rId
        if ($rp -and $prevR) {
            $cur = $rp.TotalProcessorTime
            $rCore = (($cur - $prevR).TotalSeconds / $dt) * 100.0
            $rTot = $rCore / $cores
            $prevR = $cur
            $rWs = $rp.WorkingSet64 / 1MB
            $rPriv = $rp.PrivateMemorySize64 / 1MB
        }
    }

    $gTot = 0.0; $gWs = 0.0; $gShared = 0.0
    if ($gId) {
        $gp = Get-Process -Id $gId
        if ($gp -and $prevG) {
            $cur = $gp.TotalProcessorTime
            $gTot = ((($cur - $prevG).TotalSeconds / $dt) * 100.0) / $cores
            $prevG = $cur
            $gWs = $gp.WorkingSet64 / 1MB
        }
        $gm = Get-Counter "\GPU Process Memory(pid_$gId*)\Shared Usage"
        if ($gm) { $gShared = ($gm.CounterSamples | Measure-Object CookedValue -Sum).Sum / 1MB }
    }

    $nTot = 0.0; $nWs = 0.0
    if ($nId) {
        $np = Get-Process -Id $nId
        if ($np -and $prevN) {
            $cur = $np.TotalProcessorTime
            $nTot = ((($cur - $prevN).TotalSeconds / $dt) * 100.0) / $cores
            $prevN = $cur
            $nWs = $np.WorkingSet64 / 1MB
        }
    }

    $rows += [PSCustomObject]@{
        Sample = $i
        SysCpuPct = [Math]::Round($sysCpu, 1)
        Gpu3dPct = [Math]::Round($gpu3d, 1)
        RendererCorePct = [Math]::Round($rCore, 1)
        RendererTotPct = [Math]::Round($rTot, 2)
        RendererWsMB = [Math]::Round($rWs, 1)
        RendererPrivMB = [Math]::Round($rPriv, 1)
        GpuTotPct = [Math]::Round($gTot, 2)
        GpuWsMB = [Math]::Round($gWs, 1)
        GpuSharedMB = [Math]::Round($gShared, 1)
        NodeTotPct = [Math]::Round($nTot, 2)
        NodeWsMB = [Math]::Round($nWs, 1)
    }
}

function Summ($prop) {
    $m = $rows | Measure-Object -Property $prop -Minimum -Average -Maximum
    [PSCustomObject]@{
        min = [Math]::Round($m.Minimum, 2)
        avg = [Math]::Round($m.Average, 2)
        max = [Math]::Round($m.Maximum, 2)
    }
}

$summary = [PSCustomObject]@{
    pids = @{ renderer = $rId; gpu = $gId; node = $nId; logicalCores = $cores }
    sysCpuPct = Summ 'SysCpuPct'
    gpu3dPct = Summ 'Gpu3dPct'
    rendererCorePct = Summ 'RendererCorePct'
    rendererTotPct = Summ 'RendererTotPct'
    rendererWsMB = Summ 'RendererWsMB'
    rendererPrivMB = Summ 'RendererPrivMB'
    gpuWsMB = Summ 'GpuWsMB'
    gpuSharedMB = Summ 'GpuSharedMB'
    nodeWsMB = Summ 'NodeWsMB'
}

if ($Json) {
    [PSCustomObject]@{ summary = $summary; samples = $rows } | ConvertTo-Json -Depth 5
} else {
    Write-Output ("Tracking PIDs -> Renderer: {0} | GPU: {1} | Node: {2} | Cores: {3}" -f $rId, $gId, $nId, $cores)
    $rows | Format-Table -AutoSize
    Write-Output "=== SUMMARY ==="
    $summary | ConvertTo-Json -Depth 4
}
