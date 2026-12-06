param(
    [ValidateSet("query", "flash-p2", "flash-p3", "flash-p4", "flash-p5", "flash-p6", "flash-p7", "flash-p8", "flash-custom", "rollback-stock")]
    [string]$Action = "query",
    [string]$LogPath = "",
    [string]$CustomBinPath = ""
)

$ErrorActionPreference = "Stop"

# Official MSI tools (MsiHid.dll, MSI_B310_UpdateTool.exe, MSIDTOLEDISPDll.dll, NuSDKFWTOOL) are x86
if ([IntPtr]::Size -ne 4) {
    $x86Ps = Join-Path $env:WINDIR "SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
    $fwdArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath, "-Action", $Action)
    if ($LogPath) {
        $fwdArgs += @("-LogPath", $LogPath)
    }
    if ($CustomBinPath) {
        $fwdArgs += @("-CustomBinPath", $CustomBinPath)
    }
    & $x86Ps @fwdArgs
    exit $LASTEXITCODE
}

$RootDir = Split-Path -Parent $PSScriptRoot
$FlasherDir = Join-Path $RootDir "flasher"
$StockPath = Join-Path $RootDir "stock\MS_B130_LCLCD_v0005_20210617_woCKS.bin"
$StockExpectedSha256 = "eee6650d77f27488cdade01d162dfcb5d78e76505ff15bea7a3feb637d6ff9de"
$StockExpectedSum16 = 0xFBC9
$P2Path = Join-Path $RootDir "build\k360_p2_safety_spim.bin"
$P2MetaPath = Join-Path $RootDir "build\k360_p2_meta.json"
$P3Path = Join-Path $RootDir "build\k360_p3_perf.bin"
$P3MetaPath = Join-Path $RootDir "build\k360_p3_meta.json"
$P4Path = Join-Path $RootDir "build\k360_p4_index.bin"
$P4MetaPath = Join-Path $RootDir "build\k360_p4_meta.json"
$P5Path = Join-Path $RootDir "build\k360_p5_final.bin"
$P5MetaPath = Join-Path $RootDir "build\k360_p5_meta.json"
$P6Path = Join-Path $RootDir "build\k360_p6_pdma_lzw.bin"
$P6MetaPath = Join-Path $RootDir "build\k360_p6_meta.json"
$P7Path = Join-Path $RootDir "build\k360_p7_spi64_turbo.bin"
$P7MetaPath = Join-Path $RootDir "build\k360_p7_meta.json"
$P8Path = Join-Path $RootDir "build\k360_p8_k360s_turbo.bin"
$P8MetaPath = Join-Path $RootDir "build\k360_p8_meta.json"

if ($LogPath) {
    $logDir = Split-Path -Parent $LogPath
    if ($logDir) { New-Item -ItemType Directory -Force -Path $logDir | Out-Null }
    Set-Content -Path $LogPath -Value "" -Encoding UTF8
}

function Write-Log([string]$Msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"), $Msg
    Write-Host $line
    if ($LogPath) {
        Add-Content -Path $LogPath -Value $line -Encoding UTF8
    }
}

[System.Environment]::CurrentDirectory = $FlasherDir
Set-Location $FlasherDir
$env:PATH = "$FlasherDir;$(Join-Path $FlasherDir 'SDK');$env:PATH"

$Asm = [System.Reflection.Assembly]::LoadFrom((Join-Path $FlasherDir "MSI_B310_UpdateTool.exe"))
$NF = $Asm.GetType("MSI_7B10_OLED_UpdateTool.Nuvoton_FW_Update")
$HB = $Asm.GetType("MSI_7B10_OLED_UpdateTool.HID_Basic")
$MD = $Asm.GetType("MSI_7B10_OLED_UpdateTool.MSIDTOLEDISPDll")

function Get-FileSum16([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    [int]$s = 0
    foreach ($b in $bytes) {
        $s = ($s + $b) -band 0xFFFF
    }
    return $s
}

function Query-K360([bool]$UseMutex) {
    $mtx = $null
    $acquired = $false
    try {
        if ($UseMutex) {
            try {
                $mtx = [System.Threading.Mutex]::OpenExisting("Global\Access_USB_Sensors")
                $acquired = $mtx.WaitOne(5000)
                if (-not $acquired) {
                    throw "Timed out waiting for Global\Access_USB_Sensors mutex"
                }
            } catch [System.Threading.WaitHandleCannotBeOpenedException] {
                $mtx = $null
            }
        }

        $apromConn = $NF::IsB130Connected_Number()
        $ldromConn = $HB::IsDeviceConnect_Number([uint16]0x0416, [uint16]0x3F00, [uint16]0, [uint16]1)

        $mi = [byte]0
        $rMi = $NF::GetCurrentModelIndex([ref]$mi, [uint16]0xB130)
        Start-Sleep -Milliseconds 50

        $ledVer = [byte]0
        $rLed = $NF::APROM_Get_FwVersion_APROM([ref]$ledVer, [uint16]0xB130)
        Start-Sleep -Milliseconds 50

        $oledVer = [byte]0
        $rOled = $NF::Get_OLED_FwVersion([ref]$oledVer, [uint16]0xB130)
        Start-Sleep -Milliseconds 50

        $spiVer = [byte]0
        $rSpi = $NF::Get_OLED_SpiVersion([ref]$spiVer, [uint16]0xB130)
        Start-Sleep -Milliseconds 50

        $oledCks = [uint16]0
        $rCks = $MD::_GetTargetOLEDChecksum([uint16]0x0DB0, [uint16]0xB130, [ref]$oledCks)

        return [PSCustomObject]@{
            aprom_conn = $apromConn
            ldrom_conn = $ldromConn
            mi_ret     = $rMi
            mi         = $mi
            led_ret    = $rLed
            led_ver    = $ledVer
            oled_ret   = $rOled
            oled_ver   = $oledVer
            spi_ret    = $rSpi
            spi_ver    = $spiVer
            cks_ret    = $rCks
            oled_cks   = $oledCks
        }
    } finally {
        if ($acquired -and $null -ne $mtx) {
            try { $mtx.ReleaseMutex() } catch {}
        }
        if ($null -ne $mtx) {
            $mtx.Dispose()
        }
    }
}

function Format-Query($q) {
    return ("aprom={0} ldrom={1} MI_ret={2} MI=0x{3:X2} LED_ret={4} LED=0x{5:X2} OLED_ret={6} OLED=0x{7:X2} SPI_ret={8} SPI=0x{9:X2} CKS_ret={10} CKS=0x{11:X4}" -f `
        $q.aprom_conn, $q.ldrom_conn, $q.mi_ret, $q.mi, $q.led_ret, $q.led_ver, `
        $q.oled_ret, $q.oled_ver, $q.spi_ret, $q.spi_ver, $q.cks_ret, $q.oled_cks)
}

if ($Action -eq "query") {
    $q = Query-K360 -UseMutex $true
    Write-Log ("QUERY: " + (Format-Query $q))
    if ($q.aprom_conn -ne 1 -or $q.oled_ret -ne 1) {
        exit 2
    }
    exit 0
}

# Flash / Rollback Actions require Administrator elevation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Action '$Action' requires Administrator privileges to safely stop MSI_Center_Service."
}

# Pre-flight hash & checksum verification
if (-not (Test-Path -LiteralPath $StockPath)) { throw "Missing stock binary: $StockPath" }
$stockSha = (Get-FileHash -Path $StockPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($stockSha -ne $StockExpectedSha256) {
    throw "Stock backup SHA-256 mismatch: got $stockSha, expected $StockExpectedSha256"
}
$stockSum = Get-FileSum16 $StockPath
if ($stockSum -ne $StockExpectedSum16) {
    throw ("Stock backup sum16 mismatch: 0x{0:X4}" -f $stockSum)
}

$PatchTargets = @{
    "flash-p2" = @{ Bin = $P2Path; Meta = $P2MetaPath }
    "flash-p3" = @{ Bin = $P3Path; Meta = $P3MetaPath }
    "flash-p4" = @{ Bin = $P4Path; Meta = $P4MetaPath }
    "flash-p5" = @{ Bin = $P5Path; Meta = $P5MetaPath }
    "flash-p6" = @{ Bin = $P6Path; Meta = $P6MetaPath }
    "flash-p7" = @{ Bin = $P7Path; Meta = $P7MetaPath }
    "flash-p8" = @{ Bin = $P8Path; Meta = $P8MetaPath }
}

$TargetBin = $null
$ExpectedSum16 = 0
$ExpectedSha256 = ""
if ($PatchTargets.ContainsKey($Action)) {
    $cfg = $PatchTargets[$Action]
    if (-not (Test-Path -LiteralPath $cfg.Bin)) { throw "Missing patched binary: $($cfg.Bin)" }
    if (-not (Test-Path -LiteralPath $cfg.Meta)) { throw "Missing patched metadata: $($cfg.Meta)" }
    $meta = Get-Content -Raw -LiteralPath $cfg.Meta | ConvertFrom-Json
    $ExpectedSha256 = $meta.audit.sha256.ToLowerInvariant()
    $ExpectedSum16 = [Convert]::ToInt32($meta.audit.sum16, 16)
    $actualSha = (Get-FileHash -Path $cfg.Bin -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $ExpectedSha256) {
        throw "$Action binary SHA-256 mismatch: $actualSha != $ExpectedSha256"
    }
    $actualSum = Get-FileSum16 $cfg.Bin
    if ($actualSum -ne $ExpectedSum16) {
        throw ("$Action binary sum16 mismatch: 0x{0:X4} != 0x{1:X4}" -f $actualSum, $ExpectedSum16)
    }
    $TargetBin = $cfg.Bin
} elseif ($Action -eq "flash-custom") {
    if (-not $CustomBinPath -or -not (Test-Path -LiteralPath $CustomBinPath)) {
        throw "Missing custom firmware binary: $CustomBinPath"
    }
    $cBytes = [System.IO.File]::ReadAllBytes($CustomBinPath)
    if ($cBytes.Length -lt 65536 -or $cBytes.Length -gt 524288) {
        throw "Custom firmware size $($cBytes.Length) B out of valid M481 APROM range (64 KB .. 512 KB)!"
    }
    $vecSp = [BitConverter]::ToUInt32($cBytes, 0)
    $vecReset = [BitConverter]::ToUInt32($cBytes, 4)
    if ($vecSp -ne 0x20011558 -or $vecReset -ne 0x00000231) {
        throw ("Invalid K360 M481 vector table: SP=0x{0:X8} Reset=0x{1:X8} (expected 0x20011558 / 0x00000231)" -f $vecSp, $vecReset)
    }
    $ExpectedSha256 = (Get-FileHash -Path $CustomBinPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $ExpectedSum16 = Get-FileSum16 $CustomBinPath
    $TargetBin = $CustomBinPath
} else {
    $ExpectedSha256 = $StockExpectedSha256
    $ExpectedSum16 = $StockExpectedSum16
    $TargetBin = $StockPath
}

Write-Log ("Pre-flight OK: Action={0}, Target={1}, ExpectedSum16=0x{2:X4}, SHA256={3}" -f $Action, $TargetBin, $ExpectedSum16, $ExpectedSha256)

$svc = Get-Service -Name "MSI_Center_Service" -ErrorAction SilentlyContinue
$wasRunning = ($null -ne $svc -and $svc.Status -eq "Running")

try {
    if ($wasRunning) {
        Write-Log "Stopping MSI_Center_Service..."
        & sc.exe stop "MSI_Center_Service" | Out-Null
        $tStop = [DateTime]::UtcNow
        while (([DateTime]::UtcNow - $tStop).TotalSeconds -lt 12) {
            $svcNow = Get-Service -Name "MSI_Center_Service" -ErrorAction SilentlyContinue
            if ($null -eq $svcNow -or $svcNow.Status -ne "Running") { break }
            Start-Sleep -Milliseconds 300
        }
        foreach ($procName in @("MSI.CentralServer", "MSI_Central_Service", "LEDKeeper2")) {
            Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        }
        $svcCheck = Get-Service -Name "MSI_Center_Service" -ErrorAction SilentlyContinue
        if ($null -ne $svcCheck -and $svcCheck.Status -eq "Running") {
            & taskkill.exe /F /FI "SERVICES eq MSI_Center_Service" | Out-Null
            Start-Sleep -Seconds 2
            $svcCheck = Get-Service -Name "MSI_Center_Service" -ErrorAction SilentlyContinue
            if ($null -ne $svcCheck -and $svcCheck.Status -eq "Running") {
                throw "Failed to stop MSI_Center_Service cleanly before flash!"
            }
        }
    } else {
        foreach ($procName in @("MSI.CentralServer", "MSI_Central_Service", "LEDKeeper2")) {
            Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2

    $qPre = Query-K360 -UseMutex $false
    Write-Log ("PRE-FLASH: " + (Format-Query $qPre))
    if ($qPre.aprom_conn -ne 1 -or $qPre.mi -ne 0x30) {
        throw "K360 not cleanly detected in APROM before flash!"
    }

    Write-Log "Sending Set_OLED_StartISPProcess (x2, 1s apart)..."
    $rIsp1 = $NF::Set_OLED_StartISPProcess([uint16]0xB130)
    Start-Sleep -Seconds 1
    $rIsp2 = $NF::Set_OLED_StartISPProcess([uint16]0xB130)
    Start-Sleep -Seconds 1
    Write-Log ("StartISPProcess results: r1={0}, r2={1}" -f $rIsp1, $rIsp2)

    $nuExe = Join-Path $FlasherDir "SDK\NuSDKFWTOOL_v1_02.exe"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $nuExe
    $psi.Arguments = "-f --M `"$TargetBin`""
    $psi.WorkingDirectory = $FlasherDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    Write-Log ("Launching NuSDKFWTOOL_v1_02.exe {0}" -f $psi.Arguments)
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    if (-not $proc.WaitForExit(120000)) {
        try { $proc.Kill() } catch {}
        throw "NuSDKFWTOOL_v1_02.exe timed out after 120s"
    }
    Write-Log ("NuSDKFWTOOL exit={0}" -f $proc.ExitCode)
    foreach ($ln in ($stdout -split "`r?`n")) {
        if ($ln.Trim()) { Write-Log ("  [NuSDK stdout] " + $ln.Trim()) }
    }
    foreach ($ln in ($stderr -split "`r?`n")) {
        if ($ln.Trim()) { Write-Log ("  [NuSDK stderr] " + $ln.Trim()) }
    }
    if (-not $stdout.Contains("Update Success.")) {
        throw "NuSDKFWTOOL_v1_02.exe did not report 'Update Success.'"
    }

    Start-Sleep -Seconds 3
    $rDisc = $NF::Set_OLED_CMD_Disconnect([uint16]0xB130)
    $rRst = $NF::Set_OLED_CMD_RESET([uint16]0xB130)
    Write-Log ("CMD_Disconnect={0}, CMD_RESET={1}" -f $rDisc, $rRst)

    Write-Log "Waiting 5s for M481 APROM boot..."
    Start-Sleep -Seconds 5

    $qPost = Query-K360 -UseMutex $false
    Write-Log ("POST-FLASH: " + (Format-Query $qPost))
    if ($qPost.aprom_conn -ne 1 -or $qPost.oled_ret -ne 1 -or $qPost.oled_ver -ne 0x05 -or $qPost.oled_cks -ne $ExpectedSum16) {
        throw ("POST-FLASH verification failed! Expected OLED=0x05 & CKS=0x{0:X4}, got {1}" -f $ExpectedSum16, (Format-Query $qPost))
    }
    Write-Log ("POST-FLASH VERIFY PASSED: OLED=0x{0:X2}, CKS=0x{1:X4}" -f $qPost.oled_ver, $qPost.oled_cks)

    $runWdtSoak = ($Action -in @("flash-p2", "flash-p3", "flash-p4", "flash-p5", "flash-p6", "flash-p7", "flash-p8")) -or ($Action -eq "flash-custom" -and $ExpectedSum16 -ne $StockExpectedSum16)
    if ($runWdtSoak) {
        Write-Log "Starting 35-second real-silicon WDT liveness soak (exceeds 26.2s WDT timeout)..."
        Start-Sleep -Seconds 35
        $qSoak = Query-K360 -UseMutex $false
        Write-Log ("POST-35S-SOAK: " + (Format-Query $qSoak))
        if ($qSoak.aprom_conn -ne 1 -or $qSoak.oled_ret -ne 1 -or $qSoak.oled_ver -ne 0x05 -or $qSoak.oled_cks -ne $ExpectedSum16) {
            throw ("POST-35S-SOAK failed! " + (Format-Query $qSoak))
        }
        Write-Log "35-SECOND WDT LIVENESS SOAK PASSED!"
    }
} finally {
    if ($wasRunning) {
        Write-Log "Restarting MSI_Center_Service..."
        Start-Service -Name "MSI_Center_Service"
        $svc = Get-Service -Name "MSI_Center_Service"
        $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(15))
        Start-Sleep -Seconds 5
        Write-Log ("MSI_Center_Service status={0}" -f $svc.Status)
    }
}

Write-Log "ALL OPERATIONS COMPLETED CLEANLY."
exit 0
