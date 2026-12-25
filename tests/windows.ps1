# SPDX-License-Identifier: GPL-2.0-only
<#
.SYNOPSIS
Build and run the pure core tests with existing Zig and Windows json-c tools.
.DESCRIPTION
No downloads, elevation, package installation, CGI, or device access. The only
compiled production sources are validate.c, request.c, and json_util.c. A generated
arpa/inet.h forwards address conversion to WinSock without changing validate.c.
Use Linux CI for the complete native backend and ASan/UBSan/leak checks.
.PARAMETER ZigPath
Existing zig.exe. Defaults only to Zig 0.14.1 in the approved OpenCode temp tools.
.PARAMETER JsonPrefix
Existing Windows json-c prefix containing include/json-c/json.h and lib/libjson-c.a,
built for x86_64-windows-gnu. Defaults to staging-win in the same temp tools root.
#>
[CmdletBinding()]
param(
    [string] $ZigPath,
    [string] $JsonPrefix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'This adapter runner requires Windows. On Linux, use bash tests/host.sh.'
}

$ToolRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode\r3g-tools'
if ([string]::IsNullOrWhiteSpace($ZigPath)) {
    $ZigPath = Join-Path $ToolRoot 'zig-x86_64-windows-0.14.1\zig.exe'
}
if ([string]::IsNullOrWhiteSpace($JsonPrefix)) {
    $JsonPrefix = Join-Path $ToolRoot 'staging-win'
}
if (-not (Test-Path -LiteralPath $ZigPath -PathType Leaf)) {
    throw "Existing zig.exe not found: $ZigPath. Supply -ZigPath or use Linux CI; no tools are downloaded."
}
if (-not (Test-Path -LiteralPath $JsonPrefix -PathType Container)) {
    throw "Existing Windows json-c prefix not found: $JsonPrefix. Supply -JsonPrefix or use Linux CI."
}

$ZigPath = (Resolve-Path -LiteralPath $ZigPath).ProviderPath
$JsonPrefix = (Resolve-Path -LiteralPath $JsonPrefix).ProviderPath
$JsonInclude = Join-Path $JsonPrefix 'include'
$JsonLibrary = Join-Path $JsonPrefix 'lib\libjson-c.a'
foreach ($RequiredFile in @((Join-Path $JsonInclude 'json-c\json.h'), $JsonLibrary)) {
    if (-not (Test-Path -LiteralPath $RequiredFile -PathType Leaf)) {
        throw "Missing real Windows json-c development file: $RequiredFile"
    }
}

$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$Source = Join-Path $Root 'package\r3g-ui\src'
$Sources = @(
    (Join-Path $Root 'tests\test_core.c'),
    (Join-Path $Source 'validate.c'),
    (Join-Path $Source 'request.c'),
    (Join-Path $Source 'json_util.c')
)
foreach ($RequiredFile in $Sources) {
    if (-not (Test-Path -LiteralPath $RequiredFile -PathType Leaf)) {
        throw "Missing core test source: $RequiredFile"
    }
}

$Build = Join-Path $Root 'build\windows-tests'
$Compat = Join-Path $Build 'compat'
$Arpa = Join-Path $Compat 'arpa'
$Binary = Join-Path $Build 'test-core.exe'
New-Item -ItemType Directory -Force -Path $Arpa | Out-Null
$Adapter = @'
/* Test-host adapter only. OpenWrt builds use musl's real arpa/inet.h. */
#ifndef R3G_TEST_WIN_INET_H
#define R3G_TEST_WIN_INET_H
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
'@
[IO.File]::WriteAllText((Join-Path $Arpa 'inet.h'), $Adapter + "`n", [Text.UTF8Encoding]::new($false))

$CompilerArguments = @(
    'cc', '-target', 'x86_64-windows-gnu',
    '-std=c99', '-Wall', '-Wextra', '-Werror', '-O2',
    '-I', $Compat, '-I', $JsonInclude, '-I', $Source
) + $Sources + @($JsonLibrary, '-lws2_32', '-o', $Binary)

$PreviousLocalCache = $env:ZIG_LOCAL_CACHE_DIR
$PreviousGlobalCache = $env:ZIG_GLOBAL_CACHE_DIR
Push-Location -LiteralPath $Build
try {
    $env:ZIG_LOCAL_CACHE_DIR = Join-Path $Build 'zig-local-cache'
    $env:ZIG_GLOBAL_CACHE_DIR = Join-Path $Build 'zig-global-cache'
    Write-Host 'Building Windows core tests only (WinSock address-conversion adapter).'
    & $ZigPath @CompilerArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Core compilation failed (exit $LASTEXITCODE); no test executable was run."
    }
    if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
        throw 'Compiler returned without producing the core test executable.'
    }
    & $Binary
    if ($LASTEXITCODE -ne 0) {
        throw "Core tests failed (exit $LASTEXITCODE)."
    }
    Write-Host 'Windows core tests passed. Native Linux/backend/sanitizer checks still require CI.'
}
finally {
    $env:ZIG_LOCAL_CACHE_DIR = $PreviousLocalCache
    $env:ZIG_GLOBAL_CACHE_DIR = $PreviousGlobalCache
    Pop-Location
}
