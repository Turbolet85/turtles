#!/usr/bin/env pwsh
# scripts/ci-gates.ps1 — five-verb PowerShell 7 verification script for turtles CI and local contributors.
# Verbs: boot | run | status | cleanup | logs (zero daemons, zero HTTP endpoints).

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
Set-Location $RepoRoot

$StateDir = if ($env:TURTLES_CI_STATE_DIR) { $env:TURTLES_CI_STATE_DIR } else { Join-Path $RepoRoot 'target/ci-gates' }
$LogsDir = Join-Path $StateDir 'logs'
$ScratchDir = Join-Path $StateDir 'scratch'
$StatusFile = Join-Path $StateDir 'status.json'
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }

function Get-NowUtc {
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Get-NowMs {
    return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Ensure-StateDirs {
    foreach ($dir in @($StateDir, $LogsDir, $ScratchDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        if ($IsWindows) {
            $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            & icacls $dir /inheritance:r /grant:r "${user}:(OI)(CI)F" 2>$null | Out-Null
        } else {
            & chmod 700 $dir
        }
    }
}

function Emit-Event {
    param(
        [string]$LogFile,
        [string]$Level,
        [string]$EventType,
        [string]$RunId,
        [string]$CommandName,
        [string]$Suite,
        [int]$ExitCode,
        [long]$DurationMs,
        [string]$Message
    )
    $obj = [ordered]@{
        timestamp   = (Get-NowUtc)
        level       = $Level
        event_type  = $EventType
        run_id      = $RunId
        command     = $CommandName
        suite       = $Suite
        exit_code   = $ExitCode
        duration_ms = $DurationMs
        message     = $Message
    }
    $line = $obj | ConvertTo-Json -Compress -Depth 8
    Add-Content -LiteralPath $LogFile -Value $line -Encoding utf8NoBOM
}

function Rotate-AndMirrorLogs {
    param([string]$LatestRunLog)
    if (Test-Path -LiteralPath $LatestRunLog) {
        Copy-Item -LiteralPath $LatestRunLog -Destination (Join-Path $LogsDir 'latest.jsonl') -Force
    }
    if (Test-Path -LiteralPath $LogsDir) {
        $logs = @(Get-ChildItem -LiteralPath $LogsDir -Filter '*.jsonl' -File |
            Where-Object { $_.Name -ne 'latest.jsonl' } |
            Sort-Object LastWriteTimeUtc -Descending)
        if ($logs.Count -gt 10) {
            $logs | Select-Object -Skip 10 | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-StatusAtomic {
    param(
        [string]$State,
        [string]$RunId,
        [string]$Suite,
        [int]$ExitCode,
        [string]$StartedAt,
        [string]$FinishedAt,
        [long]$DurationMs,
        [string]$BinaryVersion,
        [string]$RustcVersion,
        [string]$LastError,
        [string]$CiLog
    )
    $doc = [ordered]@{
        schema_version = 1
        state          = $State
        run_id         = $RunId
        suite          = $Suite
        exit_code      = $ExitCode
        started_at     = $StartedAt
        finished_at    = $FinishedAt
        duration_ms    = $DurationMs
        binary_version = $(if ($BinaryVersion) { $BinaryVersion } else { $null })
        rustc_version  = $(if ($RustcVersion) { $RustcVersion } else { $null })
        last_error     = $(if ($LastError) { $LastError } else { $null })
        artifacts      = [ordered]@{
            report_json    = $null
            outcomes_jsonl = $null
            ci_log         = $(if ($CiLog) { $CiLog } else { $null })
        }
    }
    $tmp = Join-Path $StateDir (".status.json." + [guid]::NewGuid().ToString('N'))
    $json = $doc | ConvertTo-Json -Depth 8
    Set-Content -LiteralPath $tmp -Value $json -Encoding utf8NoBOM
    Move-Item -LiteralPath $tmp -Destination $StatusFile -Force
}

function Test-RustcMsrv {
    $raw = (& rustc --version) 2>&1 | Out-String
    if ($raw -match '(\d+)\.(\d+)\.(\d+)') {
        $ver = [Version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
        if ($ver -lt [Version]::new(1, 89, 0)) {
            [Console]::Error.WriteLine("rustc $ver is older than MSRV 1.89.0")
            return $false
        }
        return $true
    }
    [Console]::Error.WriteLine("Unable to parse rustc version: $raw")
    return $false
}

function Test-RuntimeTemplateSync {
    param([string]$LogFile, [string]$RunId, [string]$Suite)
    $t0 = Get-NowMs
    $literalCargo = Join-Path $RepoRoot 'crates/turtles-exec/runtime_template/Cargo.toml'
    if (Test-Path -LiteralPath $literalCargo) {
        $dur = (Get-NowMs) - $t0
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'runtime_template_sync' -Suite $Suite -ExitCode 1 -DurationMs $dur -Message 'Literal crates/turtles-exec/runtime_template/Cargo.toml is forbidden (must use Cargo.toml.tmpl)'
        return $false
    }

    $tmplSrc = Join-Path $RepoRoot 'crates/turtles-exec/runtime_template/src'
    $rtSrc = Join-Path $RepoRoot 'crates/turtles-runtime/src'
    if (Test-Path -LiteralPath $tmplSrc) {
        $rtFiles = @{}
        Get-ChildItem -LiteralPath $rtSrc -Recurse -File | ForEach-Object {
            $rel = [System.IO.Path]::GetRelativePath($rtSrc, $_.FullName).Replace('\', '/')
            $rtFiles[$rel] = [System.IO.File]::ReadAllBytes($_.FullName)
        }
        $tmplFiles = @{}
        Get-ChildItem -LiteralPath $tmplSrc -Recurse -File | ForEach-Object {
            $rel = [System.IO.Path]::GetRelativePath($tmplSrc, $_.FullName).Replace('\', '/')
            $tmplFiles[$rel] = [System.IO.File]::ReadAllBytes($_.FullName)
        }
        $match = ($rtFiles.Count -eq $tmplFiles.Count)
        if ($match) {
            foreach ($k in $rtFiles.Keys) {
                if (-not $tmplFiles.ContainsKey($k)) { $match = $false; break }
                if ([System.Convert]::ToBase64String($rtFiles[$k]) -ne [System.Convert]::ToBase64String($tmplFiles[$k])) {
                    $match = $false; break
                }
            }
        }
        $dur = (Get-NowMs) - $t0
        if ($match) {
            Emit-Event -LogFile $LogFile -Level 'info' -EventType 'gate_check' -RunId $RunId -CommandName 'runtime_template_sync' -Suite $Suite -ExitCode 0 -DurationMs $dur -Message 'runtime_template/src matches crates/turtles-runtime/src byte-for-byte'
            return $true
        } else {
            Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'runtime_template_sync' -Suite $Suite -ExitCode 1 -DurationMs $dur -Message 'runtime_template/src diverged from crates/turtles-runtime/src'
            return $false
        }
    }

    $dur = (Get-NowMs) - $t0
    Emit-Event -LogFile $LogFile -Level 'info' -EventType 'gate_check' -RunId $RunId -CommandName 'runtime_template_sync' -Suite $Suite -ExitCode 0 -DurationMs $dur -Message 'runtime_template/src not materialized; verified no literal runtime_template/Cargo.toml'
    return $true
}

function Test-RuntimeZeroDeps {
    param([string]$LogFile, [string]$RunId, [string]$Suite)
    $t0 = Get-NowMs
    $metaJson = (& cargo metadata --no-deps --format-version 1) | Out-String
    if ($LASTEXITCODE -ne 0) {
        $dur = (Get-NowMs) - $t0
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'turtles_runtime_zero_deps' -Suite $Suite -ExitCode 1 -DurationMs $dur -Message 'cargo metadata failed'
        return $false
    }
    $meta = $metaJson | ConvertFrom-Json
    $pkg = $meta.packages | Where-Object { $_.name -eq 'turtles-runtime' } | Select-Object -First 1
    $dur = (Get-NowMs) - $t0
    if ($pkg) {
        $deps = @($pkg.dependencies)
        $disallowed = @($deps | Where-Object {
            $_.kind -ne 'dev' -or $_.name -ne 'loom' -or $_.target -ne 'cfg(loom)'
        })
        if ($deps.Count -le 1 -and $disallowed.Count -eq 0) {
            Emit-Event -LogFile $LogFile -Level 'info' -EventType 'gate_check' -RunId $RunId -CommandName 'turtles_runtime_zero_deps' -Suite $Suite -ExitCode 0 -DurationMs $dur -Message 'turtles-runtime has zero normal/build dependencies (only cfg(loom) dev-dep allowed)'
            return $true
        }
    }
    Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'turtles_runtime_zero_deps' -Suite $Suite -ExitCode 1 -DurationMs $dur -Message 'turtles-runtime must have zero normal/build dependencies (only cfg(loom) dev-dep loom allowed)'
    return $false
}

function Test-StrictTools {
    return ($env:CI -eq 'true') -or ($env:TURTLES_STRICT_TOOLS -eq '1')
}

function Invoke-GateCmd {
    param(
        [string]$LogFile,
        [string]$RunId,
        [string]$Suite,
        [string]$Label,
        [string]$Exe,
        [string[]]$CmdArgs
    )
    $t0 = Get-NowMs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @CmdArgs | Out-Host
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $dur = (Get-NowMs) - $t0
    if ($rc -eq 0) {
        Emit-Event -LogFile $LogFile -Level 'info' -EventType 'gate_check' -RunId $RunId -CommandName $Label -Suite $Suite -ExitCode 0 -DurationMs $dur -Message "$Label passed"
    } else {
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName $Label -Suite $Suite -ExitCode $rc -DurationMs $dur -Message "$Label failed with exit $rc"
    }
    return ($rc -eq 0)
}

function Get-JunitTestCount {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    try {
        [xml]$doc = Get-Content -LiteralPath $Path -Raw
        if ($doc.testsuites -and $doc.testsuites.tests) {
            return [int]$doc.testsuites.tests
        }
        return 0
    } catch {
        return 0
    }
}

function Invoke-Boot {
    Ensure-StateDirs
    $runId = 'boot-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + $PID
    $logFile = Join-Path $LogsDir "$runId.jsonl"
    $startedAt = Get-NowUtc
    $t0 = Get-NowMs
    $rustcVersion = ((& rustc --version) 2>$null | Out-String).Trim()
    $binaryVersion = ''
    $lastError = ''
    $rc = 0

    Emit-Event -LogFile $logFile -Level 'info' -EventType 'boot_start' -RunId $runId -CommandName 'boot' -Suite 'boot' -ExitCode 0 -DurationMs 0 -Message 'Starting turtles CI gates boot'

    if (-not (Test-RustcMsrv)) {
        $rc = 1
        $lastError = 'rustc version below MSRV 1.89.0'
    }
    if ($rc -eq 0 -and -not (Test-RuntimeTemplateSync -LogFile $logFile -RunId $runId -Suite 'boot')) {
        $rc = 1
        $lastError = 'runtime_template sync check failed'
    }
    if ($rc -eq 0 -and -not (Invoke-GateCmd -LogFile $logFile -RunId $runId -Suite 'boot' -Label 'cargo_build_workspace' -Exe 'cargo' -CmdArgs @('build', '--workspace', '--locked'))) {
        $rc = 1
        $lastError = 'cargo build --workspace --locked failed'
    }
    if ($rc -eq 0 -and -not (Invoke-GateCmd -LogFile $logFile -RunId $runId -Suite 'boot' -Label 'cargo_nextest_no_run' -Exe 'cargo' -CmdArgs @('nextest', 'run', '--workspace', '--locked', '--no-run'))) {
        $rc = 1
        $lastError = 'cargo nextest run --workspace --locked --no-run failed'
    }
    if ($rc -eq 0 -and -not (Invoke-GateCmd -LogFile $logFile -RunId $runId -Suite 'boot' -Label 'cargo_check_schema' -Exe 'cargo' -CmdArgs @('check', '-p', 'turtles-model', '--features', 'schema', '--locked'))) {
        $rc = 1
        $lastError = 'cargo check -p turtles-model --features schema --locked failed'
    }

    if ($rc -eq 0) {
        $ext = if ($IsWindows) { '.exe' } else { '' }
        $binTurtles = Join-Path $TargetDir "debug/turtles$ext"
        $binCargoTurtles = Join-Path $TargetDir "debug/cargo-turtles$ext"
        $v1 = ((& $binTurtles --version) | Out-String).Trim()
        $v2 = ((& $binCargoTurtles turtles --version) | Out-String).Trim()
        if ($v1 -ne $v2) {
            $rc = 1
            $lastError = "binary version mismatch: '$v1' vs '$v2'"
            Emit-Event -LogFile $logFile -Level 'error' -EventType 'gate_check' -RunId $runId -CommandName 'binary_version_parity' -Suite 'boot' -ExitCode 1 -DurationMs 0 -Message $lastError
        } else {
            $binaryVersion = $v1
            Emit-Event -LogFile $logFile -Level 'info' -EventType 'gate_check' -RunId $runId -CommandName 'binary_version_parity' -Suite 'boot' -ExitCode 0 -DurationMs 0 -Message "Dual binary version parity verified: $binaryVersion"
        }
    }

    $finishedAt = Get-NowUtc
    $dur = (Get-NowMs) - $t0
    $state = if ($rc -eq 0) { 'ready' } else { 'failed' }
    if ($rc -ne 0) {
        Emit-Event -LogFile $logFile -Level 'error' -EventType 'boot_complete' -RunId $runId -CommandName 'boot' -Suite 'boot' -ExitCode $rc -DurationMs $dur -Message "Boot failed: $lastError"
    } else {
        Emit-Event -LogFile $logFile -Level 'info' -EventType 'boot_complete' -RunId $runId -CommandName 'boot' -Suite 'boot' -ExitCode 0 -DurationMs $dur -Message 'Boot completed cleanly'
    }

    Rotate-AndMirrorLogs -LatestRunLog $logFile
    Write-StatusAtomic -State $state -RunId $runId -Suite 'boot' -ExitCode $rc -StartedAt $startedAt -FinishedAt $finishedAt -DurationMs $dur -BinaryVersion $binaryVersion -RustcVersion $rustcVersion -LastError $lastError -CiLog $logFile
    return $rc
}

function Invoke-NextestPass {
    param(
        [string]$LogFile,
        [string]$RunId,
        [string]$Pass,
        [string]$FilterExpr,
        [string[]]$ExtraArgs
    )
    $t0 = Get-NowMs
    $junitSrc = Join-Path $TargetDir 'nextest/ci/junit.xml'
    if (Test-Path -LiteralPath $junitSrc) { Remove-Item -LiteralPath $junitSrc -Force }

    $cmdArgs = @('nextest', 'run', '--profile', 'ci', '--locked', '--no-tests=pass') + $ExtraArgs
    if ($FilterExpr) {
        $cmdArgs += @('-E', $FilterExpr)
    }

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & cargo @cmdArgs | Out-Host
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $dur = (Get-NowMs) - $t0

    $count = 0
    if (Test-Path -LiteralPath $junitSrc) {
        $dest = Join-Path $LogsDir "junit-$Pass.xml"
        Copy-Item -LiteralPath $junitSrc -Destination $dest -Force
        $count = Get-JunitTestCount -Path $dest
    }

    if ($rc -eq 0) {
        Emit-Event -LogFile $LogFile -Level 'info' -EventType 'test_pass' -RunId $RunId -CommandName "nextest_$Pass" -Suite $Pass -ExitCode 0 -DurationMs $dur -Message "Pass $Pass succeeded ($count tests)"
    } else {
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'test_pass' -RunId $RunId -CommandName "nextest_$Pass" -Suite $Pass -ExitCode $rc -DurationMs $dur -Message "Pass $Pass failed with exit $rc"
    }

    return [PSCustomObject]@{ ExitCode = $rc; Count = $count }
}

function Invoke-StaticGates {
    param([string]$LogFile, [string]$RunId)
    $failed = $false

    if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_fmt' -Exe 'cargo' -CmdArgs @('fmt', '--all', '--', '--check'))) { $failed = $true }
    if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_clippy' -Exe 'cargo' -CmdArgs @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings'))) { $failed = $true }
    if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_deny' -Exe 'cargo' -CmdArgs @('deny', '--locked', 'check'))) { $failed = $true }
    if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_audit' -Exe 'cargo' -CmdArgs @('audit', '--deny', 'warnings', '--file', 'Cargo.lock'))) { $failed = $true }
    if (-not (Test-RuntimeZeroDeps -LogFile $LogFile -RunId $RunId -Suite 'static-gates')) { $failed = $true }
    if (-not (Test-RuntimeTemplateSync -LogFile $LogFile -RunId $RunId -Suite 'static-gates')) { $failed = $true }
    if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_check_schema' -Exe 'cargo' -CmdArgs @('check', '-p', 'turtles-model', '--features', 'schema', '--locked'))) { $failed = $true }

    if (Get-Command zizmor -ErrorAction SilentlyContinue) {
        if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'zizmor' -Exe 'zizmor' -CmdArgs @('--pedantic', '.github/workflows'))) { $failed = $true }
    } else {
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'zizmor' -Suite 'static-gates' -ExitCode 1 -DurationMs 0 -Message "Required tool 'zizmor' not found in PATH"
        $failed = $true
    }

    if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
        if (-not (Test-Path -LiteralPath $TargetDir)) { New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null }
        $gitleaksOut = Join-Path $TargetDir 'gitleaks.json'
        $gitleaksArgs = @('detect', '--source', '.', '--config', '.gitleaks.toml', '--report-format', 'json', '--report-path', $gitleaksOut, '--redact')
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot '.git'))) {
            $gitleaksArgs += '--no-git'
        }
        if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'gitleaks' -Exe 'gitleaks' -CmdArgs $gitleaksArgs)) { $failed = $true }
    } elseif (Test-StrictTools) {
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'gitleaks' -Suite 'static-gates' -ExitCode 1 -DurationMs 0 -Message "Required strict-mode tool 'gitleaks' not found in PATH"
        $failed = $true
    } else {
        Emit-Event -LogFile $LogFile -Level 'warn' -EventType 'gate_check' -RunId $RunId -CommandName 'gitleaks' -Suite 'static-gates' -ExitCode 0 -DurationMs 0 -Message "Host tool 'gitleaks' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
    }

    if (Get-Command cargo-shear -ErrorAction SilentlyContinue) {
        if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_shear' -Exe 'cargo' -CmdArgs @('shear'))) { $failed = $true }
    } elseif (Test-StrictTools) {
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'cargo_shear' -Suite 'static-gates' -ExitCode 1 -DurationMs 0 -Message "Required strict-mode tool 'cargo-shear' not found in PATH"
        $failed = $true
    } else {
        Emit-Event -LogFile $LogFile -Level 'warn' -EventType 'gate_check' -RunId $RunId -CommandName 'cargo_shear' -Suite 'static-gates' -ExitCode 0 -DurationMs 0 -Message "Host tool 'cargo-shear' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
    }

    if ((Test-Path -LiteralPath (Join-Path $RepoRoot 'supply-chain/config.toml')) -and
        (Test-Path -LiteralPath (Join-Path $RepoRoot 'supply-chain/audits.toml')) -and
        (Test-Path -LiteralPath (Join-Path $RepoRoot 'supply-chain/imports.lock'))) {
        if (Get-Command cargo-vet -ErrorAction SilentlyContinue) {
            if (-not (Invoke-GateCmd -LogFile $LogFile -RunId $RunId -Suite 'static-gates' -Label 'cargo_vet' -Exe 'cargo' -CmdArgs @('vet', '--locked'))) { $failed = $true }
        } elseif (Test-StrictTools) {
            Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'cargo_vet' -Suite 'static-gates' -ExitCode 1 -DurationMs 0 -Message "Required strict-mode tool 'cargo-vet' not found in PATH"
            $failed = $true
        } else {
            Emit-Event -LogFile $LogFile -Level 'warn' -EventType 'gate_check' -RunId $RunId -CommandName 'cargo_vet' -Suite 'static-gates' -ExitCode 0 -DurationMs 0 -Message "Host tool 'cargo-vet' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
        }
    } else {
        $vetMsg = 'Required cargo-vet ledger file(s) missing under supply-chain/ (expected config.toml, audits.toml, imports.lock)'
        [Console]::Error.WriteLine("error: $vetMsg")
        Emit-Event -LogFile $LogFile -Level 'error' -EventType 'gate_check' -RunId $RunId -CommandName 'cargo_vet' -Suite 'static-gates' -ExitCode 1 -DurationMs 0 -Message $vetMsg
        $failed = $true
    }

    return (-not $failed)
}

function Invoke-Run {
    param([string[]]$Rest = @())
    if ($null -eq $Rest) { $Rest = @() }
    Ensure-StateDirs

    $doUnit = $false; $doInt = $false; $doE2e = $false; $doSec = $false
    $doSchema = $false; $doChaos = $false; $doPerf = $false; $doStand = $false; $doStatic = $false
    $anySuite = $false
    $filterExpr = ''

    $i = 0
    while ($i -lt $Rest.Count) {
        switch ($Rest[$i]) {
            '--unit'         { $doUnit = $true; $anySuite = $true }
            '--integration'  { $doInt = $true; $anySuite = $true }
            '--e2e'          { $doE2e = $true; $anySuite = $true }
            '--security'     { $doSec = $true; $anySuite = $true }
            '--schema'       { $doSchema = $true; $anySuite = $true }
            '--chaos'        { $doChaos = $true; $anySuite = $true }
            '--perf'         { $doPerf = $true; $anySuite = $true }
            '--stand'        { $doStand = $true; $anySuite = $true }
            '--static-gates' { $doStatic = $true; $anySuite = $true }
            '--all' {
                $doUnit = $true; $doInt = $true; $doE2e = $true
                $doSec = $true; $doSchema = $true; $doStatic = $true
                $anySuite = $true
            }
            '--filter' {
                $i++
                if ($i -ge $Rest.Count) {
                    [Console]::Error.WriteLine('run: --filter requires an argument')
                    return 2
                }
                $filterExpr = $Rest[$i]
            }
            default {
                [Console]::Error.WriteLine("run: unknown option: $($Rest[$i])")
                return 2
            }
        }
        $i++
    }

    if (-not $anySuite) { $doUnit = $true }

    $suites = [System.Collections.Generic.List[string]]::new()
    if ($doUnit) { $suites.Add('unit') }
    if ($doInt) { $suites.Add('integration') }
    if ($doE2e) { $suites.Add('e2e') }
    if ($doSec) { $suites.Add('security') }
    if ($doSchema) { $suites.Add('schema') }
    if ($doChaos) { $suites.Add('chaos') }
    if ($doPerf) { $suites.Add('perf') }
    if ($doStand) { $suites.Add('stand') }
    if ($doStatic) { $suites.Add('static-gates') }
    $suiteCsv = ($suites -join ',')

    $runId = 'run-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + $PID
    $logFile = Join-Path $LogsDir "$runId.jsonl"
    $startedAt = Get-NowUtc
    $t0 = Get-NowMs
    $rustcVersion = ((& rustc --version) 2>$null | Out-String).Trim()
    $ext = if ($IsWindows) { '.exe' } else { '' }
    $binTurtles = Join-Path $TargetDir "debug/turtles$ext"
    $binaryVersion = if (Test-Path -LiteralPath $binTurtles) { ((& $binTurtles --version) 2>$null | Out-String).Trim() } else { '' }

    Emit-Event -LogFile $logFile -Level 'info' -EventType 'run_start' -RunId $runId -CommandName 'run' -Suite $suiteCsv -ExitCode 0 -DurationMs 0 -Message "Starting suites: $suiteCsv"

    $rc = 0
    $lastError = ''
    $ranTestPass = $false
    $totalTests = 0

    if ($doUnit) {
        $ranTestPass = $true
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'unit' -FilterExpr $filterExpr -ExtraArgs @('--workspace', '--lib', '--bins')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'unit pass failed' }
    }
    if ($doInt) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^int_/)) & ($filterExpr)" } else { 'binary(/^int_/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'integration' -FilterExpr $expr -ExtraArgs @('--workspace')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'integration pass failed' }
    }
    if ($doSec) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^sec_/)) & ($filterExpr)" } else { 'binary(/^sec_/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'security' -FilterExpr $expr -ExtraArgs @('--workspace')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'security pass failed' }
    }
    if ($doSchema) {
        $ranTestPass = $true
        $resModel = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'schema_model' -FilterExpr $filterExpr -ExtraArgs @('-p', 'turtles-model', '--features', 'schema', '--test', 'int_stores_and_schemas')
        $totalTests += $resModel.Count
        if ($resModel.ExitCode -ne 0) { $rc = 1; $lastError = 'schema pass failed' }
        $resReport = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'schema_report' -FilterExpr $filterExpr -ExtraArgs @('-p', 'turtles-report', '--test', 'int_exporters_and_schemas')
        $totalTests += $resReport.Count
        if ($resReport.ExitCode -ne 0) { $rc = 1; $lastError = 'schema pass failed' }
    }
    if ($doE2e) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^e2e_/)) & ($filterExpr)" } else { 'binary(/^e2e_/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'e2e' -FilterExpr $expr -ExtraArgs @('--workspace')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'e2e pass failed' }
    }
    if ($doChaos) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^chaos_/)) & ($filterExpr)" } else { 'binary(/^chaos_/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'chaos' -FilterExpr $expr -ExtraArgs @('--workspace', '--features', 'turtles-exec/chaos-failpoints')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'chaos pass failed' }
    }
    if ($doPerf) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^perf_/)) & ($filterExpr)" } else { 'binary(/^perf_/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'perf' -FilterExpr $expr -ExtraArgs @('--release', '--workspace', '--test-threads', '1')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'perf pass failed' }
    }
    if ($doStand) {
        $ranTestPass = $true
        $expr = if ($filterExpr) { "(binary(/^e2e_real_workspace_stand_parity$/)) & ($filterExpr)" } else { 'binary(/^e2e_real_workspace_stand_parity$/)' }
        $res = Invoke-NextestPass -LogFile $logFile -RunId $runId -Pass 'stand' -FilterExpr $expr -ExtraArgs @('--release', '--workspace')
        $totalTests += $res.Count
        if ($res.ExitCode -ne 0) { $rc = 1; $lastError = 'stand pass failed' }
    }
    if ($doStatic) {
        if (-not (Invoke-StaticGates -LogFile $logFile -RunId $runId)) {
            $rc = 1
            $lastError = 'static-gates pass failed'
        }
    }

    if ($filterExpr -and $ranTestPass -and $totalTests -eq 0 -and $rc -eq 0) {
        $rc = 4
        $lastError = "filter '$filterExpr' matched zero tests across selected passes"
        Emit-Event -LogFile $logFile -Level 'error' -EventType 'filter_empty' -RunId $runId -CommandName 'run' -Suite $suiteCsv -ExitCode 4 -DurationMs 0 -Message $lastError
    }

    $finishedAt = Get-NowUtc
    $dur = (Get-NowMs) - $t0
    $state = if ($rc -eq 0) { 'ready' } else { 'failed' }
    if ($rc -ne 0) {
        Emit-Event -LogFile $logFile -Level 'error' -EventType 'run_complete' -RunId $runId -CommandName 'run' -Suite $suiteCsv -ExitCode $rc -DurationMs $dur -Message "Run failed: $lastError"
    } else {
        Emit-Event -LogFile $logFile -Level 'info' -EventType 'run_complete' -RunId $runId -CommandName 'run' -Suite $suiteCsv -ExitCode 0 -DurationMs $dur -Message "Run completed cleanly ($totalTests tests)"
    }

    Rotate-AndMirrorLogs -LatestRunLog $logFile
    Write-StatusAtomic -State $state -RunId $runId -Suite $suiteCsv -ExitCode $rc -StartedAt $startedAt -FinishedAt $finishedAt -DurationMs $dur -BinaryVersion $binaryVersion -RustcVersion $rustcVersion -LastError $lastError -CiLog $logFile
    return $rc
}

function Invoke-Status {
    param([string[]]$Rest = @())
    if ($null -eq $Rest) { $Rest = @() }
    $reportPath = ''
    $i = 0
    while ($i -lt $Rest.Count) {
        switch ($Rest[$i]) {
            '--report' {
                $i++
                if ($i -ge $Rest.Count) {
                    [Console]::Error.WriteLine('status: --report requires a path')
                    $script:ExitCode = 2
                    return
                }
                $reportPath = $Rest[$i]
            }
            default {
                [Console]::Error.WriteLine("status: unknown option: $($Rest[$i])")
                $script:ExitCode = 2
                return
            }
        }
        $i++
    }

    $doc = if (Test-Path -LiteralPath $StatusFile) {
        (Get-Content -LiteralPath $StatusFile -Raw) | ConvertFrom-Json -AsHashtable
    } else {
        $ts = Get-NowUtc
        [ordered]@{
            schema_version = 1
            state          = 'unbooted'
            run_id         = $null
            suite          = $null
            exit_code      = $null
            started_at     = $ts
            finished_at    = $ts
            duration_ms    = 0
            binary_version = $null
            rustc_version  = $null
            last_error     = $null
            artifacts      = [ordered]@{
                report_json    = $null
                outcomes_jsonl = $null
                ci_log         = $null
            }
        }
    }

    if ($reportPath) {
        if (-not (Test-Path -LiteralPath $reportPath)) {
            [Console]::Error.WriteLine("status: report file not found: $reportPath")
            $script:ExitCode = 1
            return
        }
        $reportObj = (Get-Content -LiteralPath $reportPath -Raw) | ConvertFrom-Json -AsHashtable
        $doc['artifacts']['report_json'] = $reportPath
        $doc['report_summary'] = $reportObj
    }

    $doc | ConvertTo-Json -Depth 12 | Write-Output
    $script:ExitCode = 0
}

function Invoke-Cleanup {
    param([string[]]$Rest = @())
    if ($null -eq $Rest) { $Rest = @() }
    $purgeLogs = $false
    foreach ($arg in $Rest) {
        if ($arg -eq '--purge-logs') {
            $purgeLogs = $true
        } else {
            [Console]::Error.WriteLine("cleanup: unknown option: $arg")
            $script:ExitCode = 2
            return
        }
    }

    if (Test-Path -LiteralPath $ScratchDir) { Remove-Item -LiteralPath $ScratchDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $StatusFile) { Remove-Item -LiteralPath $StatusFile -Force -ErrorAction SilentlyContinue }
    if ($purgeLogs -and (Test-Path -LiteralPath $LogsDir)) { Remove-Item -LiteralPath $LogsDir -Recurse -Force -ErrorAction SilentlyContinue }

    $tmpBase = [System.IO.Path]::GetTempPath()
    if (Test-Path -LiteralPath $tmpBase) {
        Get-ChildItem -LiteralPath $tmpBase -Filter 'turtles-scratch-*' -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $remainingScratch = if (Test-Path -LiteralPath $ScratchDir) { 1 } else { 0 }
    $remainingTemp = @(Get-ChildItem -LiteralPath $tmpBase -Filter 'turtles-scratch-*' -ErrorAction SilentlyContinue).Count

    $summary = [ordered]@{
        remaining_scratch_dirs   = $remainingScratch
        remaining_temp_artifacts = $remainingTemp
        logs_purged              = $purgeLogs
    }
    $summary | ConvertTo-Json -Compress | Write-Output

    if ($remainingScratch -eq 0 -and $remainingTemp -eq 0) {
        $script:ExitCode = 0
    } else {
        $script:ExitCode = 1
    }
}

function Invoke-Logs {
    param([string[]]$Rest = @())
    if ($null -eq $Rest) { $Rest = @() }
    $runId = ''
    $tailN = 200
    $outcomesPath = ''

    $i = 0
    while ($i -lt $Rest.Count) {
        switch ($Rest[$i]) {
            '--run-id' {
                $i++
                if ($i -ge $Rest.Count) { [Console]::Error.WriteLine('logs: --run-id requires a value'); $script:ExitCode = 2; return }
                $runId = $Rest[$i]
            }
            '--tail' {
                $i++
                if ($i -ge $Rest.Count) { [Console]::Error.WriteLine('logs: --tail requires an integer'); $script:ExitCode = 2; return }
                $tailN = [int]$Rest[$i]
            }
            '--outcomes' {
                $i++
                if ($i -ge $Rest.Count) { [Console]::Error.WriteLine('logs: --outcomes requires a path'); $script:ExitCode = 2; return }
                $outcomesPath = $Rest[$i]
            }
            default {
                [Console]::Error.WriteLine("logs: unknown option: $($Rest[$i])")
                $script:ExitCode = 2
                return
            }
        }
        $i++
    }

    $targetFile = if ($outcomesPath) {
        $outcomesPath
    } elseif ($runId) {
        Join-Path $LogsDir "$runId.jsonl"
    } else {
        Join-Path $LogsDir 'latest.jsonl'
    }

    if (-not (Test-Path -LiteralPath $targetFile)) {
        [Console]::Error.WriteLine("logs: file not found: $targetFile")
        $script:ExitCode = 1
        return
    }

    $lines = @(Get-Content -LiteralPath $targetFile -Tail $tailN)
    foreach ($line in $lines) {
        if ($line.Trim()) {
            ($line | ConvertFrom-Json) | ConvertTo-Json -Compress -Depth 8 | Write-Output
        }
    }
    $script:ExitCode = 0
}

$allArgs = @($args)
if ($allArgs.Count -lt 1) {
    [Console]::Error.WriteLine('Usage: ci-gates.ps1 {boot|run|status|cleanup|logs}')
    exit 2
}

$verb = $allArgs[0]
$restArgs = if ($allArgs.Count -gt 1) { [string[]]$allArgs[1..($allArgs.Count - 1)] } else { @() }

$script:ExitCode = 0
switch ($verb) {
    'boot'    { $script:ExitCode = Invoke-Boot }
    'run'     { $script:ExitCode = Invoke-Run -Rest $restArgs }
    'status'  { Invoke-Status -Rest $restArgs }
    'cleanup' { Invoke-Cleanup -Rest $restArgs }
    'logs'    { Invoke-Logs -Rest $restArgs }
    default {
        [Console]::Error.WriteLine('Usage: ci-gates.ps1 {boot|run|status|cleanup|logs}')
        $script:ExitCode = 2
    }
}
exit $script:ExitCode
