# SPDX-License-Identifier: GPL-2.0-only
<#
.SYNOPSIS
Compile and link the complete CGI for MIPS32r2 using existing real libraries.
.DESCRIPTION
Windows development check only: no downloads, installation, device access or
execution of the resulting Linux binary. This is NOT an OpenWrt SDK build or a
firmware image. The supplied libraries must be trusted MIPS/musl static builds
of real libuci and json-c; their hashes are recorded, not treated as provenance.
#>
[CmdletBinding()]
param(
    [string] $ZigPath,
    [string] $TargetPrefix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT' -or -not [BitConverter]::IsLittleEndian) {
    throw 'Use this runner on little-endian Windows; use the LEDE build on Linux.'
}
$ToolRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode\r3g-tools'
if ([string]::IsNullOrWhiteSpace($ZigPath)) {
    $ZigPath = Join-Path $ToolRoot 'zig-x86_64-windows-0.14.1\zig.exe'
}
if ([string]::IsNullOrWhiteSpace($TargetPrefix)) {
    $TargetPrefix = Join-Path $ToolRoot 'staging-mips'
}
foreach ($Required in @($ZigPath, (Join-Path $TargetPrefix 'include\uci.h'),
                       (Join-Path $TargetPrefix 'include\json-c\json.h'),
                       (Join-Path $TargetPrefix 'lib\libuci.a'),
                       (Join-Path $TargetPrefix 'lib\libjson-c.a'))) {
    if (-not (Test-Path -LiteralPath $Required -PathType Leaf)) {
        throw "Missing existing tool or real target development file: $Required. No tools are downloaded."
    }
}
$ZigPath = (Resolve-Path -LiteralPath $ZigPath).ProviderPath
$TargetPrefix = (Resolve-Path -LiteralPath $TargetPrefix).ProviderPath
$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$Source = Join-Path $Root 'package\r3g-ui\src'
$Sources = @((Get-ChildItem -LiteralPath $Source -Filter '*.c' -File | Sort-Object Name).FullName)
foreach ($Name in @('auth.c', 'config.c', 'json_util.c', 'main.c', 'request.c', 'status.c', 'util.c', 'validate.c')) {
    if ($Sources -notcontains (Join-Path $Source $Name)) {
        throw "Missing complete backend source: $Name"
    }
}
$Libraries = @((Join-Path $TargetPrefix 'lib\libuci.a'), (Join-Path $TargetPrefix 'lib\libjson-c.a'))
$RunID = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfff') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$Build = Join-Path (Join-Path $Root 'build\mips-link-check') $RunID
New-Item -ItemType Directory -Path $Build -Force | Out-Null
$Binary = Join-Path $Build 'r3g-api'
$Report = Join-Path $Build 'result.json'
$TrackedInputs = @($Sources + $Libraries +
    @((Get-ChildItem -LiteralPath $Source -Filter '*.h' -File).FullName) +
    @((Get-ChildItem -LiteralPath $Source -Filter '*.inc' -File).FullName) +
    @((Get-ChildItem -LiteralPath (Join-Path $TargetPrefix 'include') -Filter '*.h' -File -Recurse).FullName) +
    @($ZigPath, $PSCommandPath) | Sort-Object -Unique)
$Inputs = @($TrackedInputs | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant() }
})
$CompilerArguments = @(
    'cc', '-target', 'mipsel-linux-musleabi', '-mcpu=mips32r2',
    '-std=c99', '-Os', '-Wall', '-Wextra', '-Werror', '-Wformat=2', '-Wshadow',
    '-ffunction-sections', '-fdata-sections', '-fstack-protector-strong',
    '-I', (Join-Path $TargetPrefix 'include')
) + $Sources + $Libraries + @('-lcrypt', '-static', '-Wl,--gc-sections,-z,relro,-z,now', '-o', $Binary)

$PreviousLocalCache = $env:ZIG_LOCAL_CACHE_DIR
$PreviousGlobalCache = $env:ZIG_GLOBAL_CACHE_DIR
Push-Location -LiteralPath $Build
try {
    $Cache = Join-Path $Root 'build\mips-link-check'
    $env:ZIG_LOCAL_CACHE_DIR = Join-Path $Cache 'zig-local-cache'
    $env:ZIG_GLOBAL_CACHE_DIR = Join-Path $Cache 'zig-global-cache'
    $Version = & $ZigPath version
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read existing Zig compiler version.' }
    Write-Host "Linking all $($Sources.Count) backend sources with real static target libraries (Zig $Version)."
    & $ZigPath @CompilerArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Complete MIPS link failed (exit $LASTEXITCODE); no passing report is written."
    }

    # Verify the produced ELF rather than trusting a filename or compiler exit.
    $Bytes = [IO.File]::ReadAllBytes($Binary)
    if ($Bytes.Length -lt 52 -or $Bytes[0] -ne 127 -or $Bytes[1] -ne 69 -or
        $Bytes[2] -ne 76 -or $Bytes[3] -ne 70 -or $Bytes[4] -ne 1 -or $Bytes[5] -ne 1 -or
        [BitConverter]::ToUInt16($Bytes, 16) -ne 2 -or [BitConverter]::ToUInt16($Bytes, 18) -ne 8) {
        throw 'Output is not a little-endian ELF32 MIPS executable.'
    }
    $Flags = [BitConverter]::ToUInt32($Bytes, 36)
    if (($Flags -band 4026531840L) -ne 1879048192L -or ($Flags -band 61440) -ne 4096) {
        throw ('Output does not advertise MIPS32r2 / o32: flags=0x{0:x8}' -f $Flags)
    }
    $ProgramOffset = [BitConverter]::ToUInt32($Bytes, 28)
    $ProgramSize = [BitConverter]::ToUInt16($Bytes, 42)
    $ProgramCount = [BitConverter]::ToUInt16($Bytes, 44)
    if ($ProgramSize -lt 32 -or $ProgramCount -eq 0 -or
        ([long]$ProgramOffset + [long]$ProgramSize * $ProgramCount) -gt $Bytes.Length) {
        throw 'Invalid ELF program-header table.'
    }
    for ($Index = 0; $Index -lt $ProgramCount; $Index++) {
        if ([BitConverter]::ToUInt32($Bytes, ($ProgramOffset + $Index * $ProgramSize)) -eq 3) {
            throw 'Unexpected dynamic interpreter: this check requires a static executable.'
        }
    }
    $SectionOffset = [BitConverter]::ToUInt32($Bytes, 32)
    $SectionSize = [BitConverter]::ToUInt16($Bytes, 46)
    $SectionCount = [BitConverter]::ToUInt16($Bytes, 48)
    if ($SectionSize -lt 40 -or $SectionCount -eq 0 -or
        ([long]$SectionOffset + [long]$SectionSize * $SectionCount) -gt $Bytes.Length) {
        throw 'Invalid ELF section-header table.'
    }
    $SoftFloat = $false
    for ($Index = 0; $Index -lt $SectionCount; $Index++) {
        $Header = $SectionOffset + $Index * $SectionSize
        if ([BitConverter]::ToUInt32($Bytes, ($Header + 4)) -eq 1879048234L) {
            $ABI = [BitConverter]::ToUInt32($Bytes, ($Header + 16))
            $ABISize = [BitConverter]::ToUInt32($Bytes, ($Header + 20))
            if ($ABISize -lt 24 -or ([long]$ABI + $ABISize) -gt $Bytes.Length) {
                throw 'Invalid MIPS ABI flags section.'
            }
            $SoftFloat = $Bytes[$ABI + 2] -eq 32 -and $Bytes[$ABI + 3] -eq 2 -and $Bytes[$ABI + 7] -eq 3
        }
    }
    if (-not $SoftFloat) { throw 'MIPS32r2 software floating-point ABI was not verified.' }

    # Do not attach post-edit input hashes to a binary compiled from older bytes.
    foreach ($InputRecord in $Inputs) {
        $CurrentHash = (Get-FileHash -LiteralPath $InputRecord.path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($CurrentHash -ne $InputRecord.sha256) {
            throw "A link-check input changed during compilation: $($InputRecord.path). No passing report is written."
        }
    }
    $Result = [ordered]@{
        check = 'complete-static-MIPS-link-only'; passed = $true
        timestamp_utc = [DateTime]::UtcNow.ToString('o'); zig = "$Version"
        target = 'mipsel-linux-musleabi'; cpu = 'mips32r2'; abi = 'o32-soft-float'
        binary_bytes = $Bytes.Length; binary_sha256 = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant()
        inputs = $Inputs; compiler_arguments = $CompilerArguments
        limitations = @('Not an OpenWrt SDK or LEDE toolchain build.', 'The target binary was NOT executed.',
            'No firmware, boot, TLS, services, NAND, real-time rollback or hardware result is implied.',
            'Input hashes identify supplied libraries; obtain and verify their upstream build provenance separately.')
    }
    [IO.File]::WriteAllText($Report, ($Result | ConvertTo-Json -Depth 8) + "`n", [Text.UTF8Encoding]::new($false))
    Write-Host "Verified ELF32 little-endian MIPS32r2 / o32 / soft-float; $($Bytes.Length) bytes. Not executed."
    Write-Host "Link-check report: $Report"
}
finally {
    $env:ZIG_LOCAL_CACHE_DIR = $PreviousLocalCache
    $env:ZIG_GLOBAL_CACHE_DIR = $PreviousGlobalCache
    Pop-Location
}
