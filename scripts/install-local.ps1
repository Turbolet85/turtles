#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$env:CARGO_TERM_COLOR = 'never'

$RunningOnWindows = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
    [System.Runtime.InteropServices.OSPlatform]::Windows
)
$BinSuffix = if ($RunningOnWindows) { '.exe' } else { '' }

$CallerPwd = (Get-Location).Path
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path

function Show-Usage {
    $lines = @(
        'Usage: scripts/install-local.ps1 [OPTIONS]',
        '',
        'Build and install release binaries (`turtles` and `cargo-turtles`) from this checkout',
        'using `--locked` and default features only, then verify dual-binary version parity.',
        '',
        'Options:',
        '  --root <dir>, --prefix <dir>  Install prefix (default: $env:CARGO_HOME or ~/.cargo)',
        '  --offline                     Enforce offline Cargo build (default)',
        '  --allow-network               Allow Cargo to fetch missing locked crates',
        '  -h, --help                    Show this help message and exit'
    )
    foreach ($line in $lines) {
        [Console]::Out.WriteLine($line)
    }
}

function Fail-Usage {
    param([string]$Message)
    [Console]::Error.WriteLine("install-local: error: $Message")
    exit 2
}

function Fail-Runtime {
    param([string]$Message)
    [Console]::Error.WriteLine("install-local: error: $Message")
    exit 1
}

function Test-HasControlChars {
    param([string]$Value)
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -lt 0x20 -or $code -eq 0x7f) {
            return $true
        }
    }
    return $false
}

function Test-HasParentSegment {
    param([string]$Value)
    $segments = $Value -split '[\\/]'
    foreach ($seg in $segments) {
        if ($seg -eq '..') {
            return $true
        }
    }
    return $false
}

function Remove-TrailingSeparators {
    param([string]$Value)
    $trimmed = $Value
    while ($trimmed.Length -gt 1 -and ($trimmed.EndsWith('/') -or $trimmed.EndsWith('\'))) {
        if ($trimmed.Length -eq 3 -and $trimmed[1] -eq ':') {
            break
        }
        $trimmed = $trimmed.Substring(0, $trimmed.Length - 1)
    }
    return $trimmed
}

function Assert-ValidDirPath {
    param(
        [string]$Label,
        [string]$Raw
    )
    if ([string]::IsNullOrWhiteSpace($Raw)) {
        Fail-Usage "$Label must not be empty"
    }
    if (Test-HasControlChars -Value $Raw) {
        Fail-Usage "$Label must not contain control characters"
    }
    if (Test-HasParentSegment -Value $Raw) {
        Fail-Usage "$Label must not contain '..' path segments"
    }
}

function Get-PathEntryKind {
    param([string]$PathValue)
    $fi = [System.IO.FileInfo]::new($PathValue)
    if ($null -ne $fi.LinkTarget) {
        return 'symlink'
    }
    $di = [System.IO.DirectoryInfo]::new($PathValue)
    if ($null -ne $di.LinkTarget) {
        return 'symlink'
    }
    try {
        $attrs = [System.IO.File]::GetAttributes($PathValue)
    } catch [System.IO.FileNotFoundException] {
        return 'missing'
    } catch [System.IO.DirectoryNotFoundException] {
        return 'missing'
    }
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return 'symlink'
    }
    if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        return 'dir'
    }
    return 'file'
}

function Invoke-ExternalProcess {
    param(
        [string]$FileName,
        [string[]]$Arguments,
        [string]$WorkingDirectory,
        [string[]]$RemoveEnvVars = @()
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FileName
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($arg in $Arguments) {
        [void]$psi.ArgumentList.Add($arg)
    }
    foreach ($key in $RemoveEnvVars) {
        if ($psi.Environment.ContainsKey($key)) {
            [void]$psi.Environment.Remove($key)
        }
    }
    $psi.Environment['CARGO_TERM_COLOR'] = 'never'

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    } finally {
        $proc.Dispose()
    }
}

$allArgs = @($args)
$installRoot = ''
$installRootSet = $false
$offline = $true

$idx = 0
while ($idx -lt $allArgs.Count) {
    $arg = [string]$allArgs[$idx]
    if ($arg -eq '-h' -or $arg -eq '--help') {
        Show-Usage
        exit 0
    } elseif ($arg -eq '--offline') {
        $offline = $true
        $idx++
    } elseif ($arg -eq '--allow-network') {
        $offline = $false
        $idx++
    } elseif ($arg -eq '--root' -or $arg -eq '--prefix') {
        if (($idx + 1) -ge $allArgs.Count) {
            Fail-Usage "$arg requires a directory argument"
        }
        $installRoot = [string]$allArgs[$idx + 1]
        $installRootSet = $true
        $idx += 2
    } elseif ($arg.StartsWith('--root=') -or $arg.StartsWith('--prefix=')) {
        $eqPos = $arg.IndexOf('=')
        $installRoot = $arg.Substring($eqPos + 1)
        $installRootSet = $true
        $idx++
    } elseif ($arg.StartsWith('-')) {
        Fail-Usage "unknown option: $arg"
    } else {
        Fail-Usage "unexpected positional argument: $arg"
    }
}

if (-not $installRootSet) {
    if (-not [string]::IsNullOrEmpty($env:CARGO_HOME)) {
        $installRoot = $env:CARGO_HOME
    } elseif ($RunningOnWindows -and -not [string]::IsNullOrEmpty($env:USERPROFILE)) {
        $installRoot = Join-Path $env:USERPROFILE '.cargo'
    } elseif (-not [string]::IsNullOrEmpty($env:HOME)) {
        $installRoot = Join-Path $env:HOME '.cargo'
    } else {
        Fail-Usage 'install prefix not specified and neither CARGO_HOME nor HOME/USERPROFILE is set'
    }
}

Assert-ValidDirPath -Label 'install prefix' -Raw $installRoot
if (-not [System.IO.Path]::IsPathRooted($installRoot)) {
    $installRoot = [System.IO.Path]::Combine($CallerPwd, $installRoot)
}
$installRoot = Remove-TrailingSeparators -Value $installRoot

$targetDir = if (-not [string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) {
    $env:CARGO_TARGET_DIR
} else {
    Join-Path $RepoRoot 'target'
}
Assert-ValidDirPath -Label 'target directory' -Raw $targetDir
if (-not [System.IO.Path]::IsPathRooted($targetDir)) {
    $targetDir = [System.IO.Path]::Combine($CallerPwd, $targetDir)
}
$targetDir = Remove-TrailingSeparators -Value $targetDir

$rootKind = Get-PathEntryKind -PathValue $installRoot
if ($rootKind -eq 'symlink') {
    Fail-Usage 'install prefix must not be a symlink'
}
if ($rootKind -eq 'file') {
    Fail-Usage 'install prefix exists and is not a directory'
}

$binDir = Join-Path $installRoot 'bin'
$binDirKind = Get-PathEntryKind -PathValue $binDir
if ($binDirKind -eq 'symlink') {
    Fail-Usage 'install bin directory must not be a symlink'
}
if ($binDirKind -eq 'file') {
    Fail-Usage 'install bin path exists and is not a directory'
}

$binTurtles = Join-Path $binDir "turtles$BinSuffix"
$binCargoTurtles = Join-Path $binDir "cargo-turtles$BinSuffix"
foreach ($binPath in @($binTurtles, $binCargoTurtles)) {
    $kind = Get-PathEntryKind -PathValue $binPath
    if ($kind -eq 'symlink') {
        Fail-Usage 'installed binary path must not be a symlink'
    }
    if ($kind -eq 'dir') {
        Fail-Usage 'installed binary path exists and is not a regular file'
    }
}

$targetKind = Get-PathEntryKind -PathValue $targetDir
if ($targetKind -eq 'symlink') {
    Fail-Usage 'target directory must not be a symlink'
}
if ($targetKind -eq 'file') {
    Fail-Usage 'target directory exists and is not a directory'
}

$rootManifest = Join-Path $RepoRoot 'Cargo.toml'
$lockManifest = Join-Path $RepoRoot 'Cargo.lock'
$cliDir = Join-Path (Join-Path $RepoRoot 'crates') 'turtles-cli'
$cliManifest = Join-Path $cliDir 'Cargo.toml'
foreach ($requiredFile in @($rootManifest, $lockManifest, $cliManifest)) {
    if ((Get-PathEntryKind -PathValue $requiredFile) -ne 'file') {
        Fail-Runtime "required workspace file missing or invalid: $requiredFile"
    }
}

function Get-WorkspaceVersion {
    param([string]$ManifestPath)
    $inSection = $false
    foreach ($rawLine in [System.IO.File]::ReadLines($ManifestPath)) {
        $line = $rawLine.TrimEnd("`r")
        if ($line -match '^\s*\[workspace\.package\]\s*(#.*)?$') {
            $inSection = $true
            continue
        }
        if ($inSection -and ($line -match '^\s*\[')) {
            break
        }
        if ($inSection -and ($line -match '^\s*version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*(#.*)?$')) {
            return $Matches[1]
        }
    }
    Fail-Runtime 'failed to parse [workspace.package] version from Cargo.toml'
}

$expectedVersion = Get-WorkspaceVersion -ManifestPath $rootManifest
$cargoExe = if (-not [string]::IsNullOrEmpty($env:CARGO)) { $env:CARGO } else { 'cargo' }

$treeArgs = [System.Collections.Generic.List[string]]::new()
foreach ($tok in @('tree', '-p', 'turtles-cli', '-e', 'normal', '--locked')) {
    [void]$treeArgs.Add($tok)
}
$installArgs = [System.Collections.Generic.List[string]]::new()
foreach ($tok in @('install', '--path', $cliDir, '--bins', '--profile', 'release', '--locked')) {
    [void]$installArgs.Add($tok)
}
if ($offline) {
    [void]$treeArgs.Add('--offline')
    [void]$installArgs.Add('--offline')
}
foreach ($tok in @('--force', '--no-track', '--root', $installRoot, '--target-dir', $targetDir)) {
    [void]$installArgs.Add($tok)
}

$treeResult = Invoke-ExternalProcess -FileName $cargoExe -Arguments $treeArgs.ToArray() -WorkingDirectory $RepoRoot
if ($treeResult.ExitCode -ne 0) {
    if (-not [string]::IsNullOrEmpty($treeResult.StdErr)) {
        [Console]::Error.Write($treeResult.StdErr)
    }
    if ($offline) {
        Fail-Runtime "offline dependency check failed; pre-populate the Cargo cache with 'cargo fetch --locked' or re-run with '--allow-network'"
    }
    Fail-Runtime 'dependency graph check failed'
}

$forbiddenCrates = @('faultkit', 'loom', 'generator', 'serial_test', 'proptest', 'mockall', 'hdrhistogram')
foreach ($crate in $forbiddenCrates) {
    if ($treeResult.StdOut -match "(?m)(?:^|[^A-Za-z0-9_-])$crate(?:[^A-Za-z0-9_-]|$)") {
        Fail-Runtime "forbidden crate '$crate' found in turtles-cli normal dependency graph"
    }
}

$installResult = Invoke-ExternalProcess `
    -FileName $cargoExe `
    -Arguments $installArgs.ToArray() `
    -WorkingDirectory $RepoRoot `
    -RemoveEnvVars @('CARGO_INSTALL_ROOT')

if (-not [string]::IsNullOrEmpty($installResult.StdOut)) {
    [Console]::Error.Write($installResult.StdOut)
}
if (-not [string]::IsNullOrEmpty($installResult.StdErr)) {
    [Console]::Error.Write($installResult.StdErr)
}
if ($installResult.ExitCode -ne 0) {
    if ($offline) {
        Fail-Runtime "offline release install failed; pre-populate the Cargo cache with 'cargo fetch --locked' or re-run with '--allow-network'"
    }
    Fail-Runtime 'release install failed'
}

foreach ($binPath in @($binTurtles, $binCargoTurtles)) {
    if ((Get-PathEntryKind -PathValue $binPath) -ne 'file') {
        Fail-Runtime "installed binary missing or symlink: $binPath"
    }
}

function Assert-BinaryVersion {
    param(
        [string]$BinPath,
        [string[]]$BinArgs
    )
    $res = Invoke-ExternalProcess `
        -FileName $BinPath `
        -Arguments $BinArgs `
        -WorkingDirectory $RepoRoot `
        -RemoveEnvVars @('RUST_LOG', 'OTEL_EXPORTER_OTLP_ENDPOINT', 'TURTLES_MUTANT_ID', 'TURTLES_REACH_OUT')
    if ($res.ExitCode -ne 0) {
        Fail-Runtime "version check failed for $BinPath"
    }
    if (-not [string]::IsNullOrEmpty($res.StdErr)) {
        Fail-Runtime "version check emitted non-empty stderr for $BinPath"
    }
    $expectedLine = "turtles $expectedVersion"
    $expectedLf = "$expectedLine`n"
    $expectedCrlf = "$expectedLine`r`n"
    if ($res.StdOut -ne $expectedLf -and $res.StdOut -ne $expectedCrlf) {
        Fail-Runtime "version output mismatch for ${BinPath}: expected '$expectedLine'"
    }
    if (Test-HasControlChars -Value $expectedLine) {
        Fail-Runtime "version output contained control bytes for $BinPath"
    }
}

Assert-BinaryVersion -BinPath $binTurtles -BinArgs @('--version')
Assert-BinaryVersion -BinPath $binCargoTurtles -BinArgs @('turtles', '--version')

[Console]::Out.WriteLine("install-local: installed turtles $expectedVersion (turtles, cargo-turtles)")
