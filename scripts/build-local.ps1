# Build locally without installing or starting VPN components.
[CmdletBinding()]
param(
    [ValidateSet('BackendOnly', 'Full', 'Release')]
    [string]$Mode = 'Full',
    [string]$WinDivertRuntimeDir,
    [string]$MsysRoot = 'C:\msys64',
    [ValidateRange(1, 128)]
    [int]$Jobs = [Math]::Min([Environment]::ProcessorCount, 12),
    [ValidatePattern('^[0-9][a-zA-Z0-9.-]*$')]
    [string]$Version
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root 'build'
$bash = Join-Path $MsysRoot 'usr\bin\bash.exe'
$objdump = Join-Path $MsysRoot 'mingw64\bin\objdump.exe'
$runtime = Join-Path $build 'windivert-runtime'
$backend = Join-Path $build 'charon-install'
$runtimeHashes = [ordered]@{
    # Official 2.2.2-A x64 file hashes independently published in
    # https://github.com/Spencer0187/Spencer-Macro-Utilities/blob/main/THIRD_PARTY_NOTICES.md
    'WinDivert.dll'   = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
    'WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
}

function Invoke-Msys([string]$Command) {
    $step = Join-Path $build 'msys-local-step.sh'
    $setup = 'set -e; export BASH_ENV="$PWD/build/msys-build-env.sh"'
    [IO.File]::WriteAllText($step, $setup + "`n" + ($Command -replace "`r`n", "`n") + "`n")
    & $bash -lc 'bash build/msys-local-step.sh'
    if ($LASTEXITCODE -ne 0) { throw "MSYS2 build step failed (exit $LASTEXITCODE). See output above." }
}

function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "Unexpected SHA256: $Path"
    }
}

function Copy-WinDivertRuntime([string]$Source, [string]$Destination) {
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($name in $runtimeHashes.Keys) {
        $inputFile = Join-Path $Source $name
        $outputFile = Join-Path $Destination $name
        if ($inputFile -ne $outputFile) { Copy-Item -LiteralPath $inputFile -Destination $outputFile -Force }
        Assert-Hash $outputFile $runtimeHashes[$name]
    }
}

if (!(Test-Path -LiteralPath $bash -PathType Leaf)) { throw "MSYS2 bash missing: $bash" }
if ($WinDivertRuntimeDir) { $WinDivertRuntimeDir = (Resolve-Path -LiteralPath $WinDivertRuntimeDir).Path }
$envNames = 'MSYSTEM', 'CHERE_INVOKING', 'DHC_BUILD_JOBS', 'PATH', 'DOTNET_ROOT'
$previousEnv = @{}
$buildLock = $null
foreach ($name in $envNames) { $previousEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

Push-Location -LiteralPath $root
try {
    $env:MSYSTEM = 'MINGW64'
    $env:CHERE_INVOKING = '1'
    $env:DHC_BUILD_JOBS = [string]$Jobs
    New-Item -ItemType Directory -Path $build -Force | Out-Null
    try {
        $buildLock = [IO.File]::Open((Join-Path $build '.local-build.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    }
    catch [IO.IOException] {
        throw "Could not lock $build for a local build. Check for another running build."
    }
    # Export only CRLF handling to child shells. Autotools wrappers need
    # their normal shell options.
    Set-Content -LiteralPath (Join-Path $build 'msys-build-env.sh') -Value 'set -o igncr' -Encoding ascii -NoNewline

    if ($Mode -ne 'BackendOnly') {
        if (!$WinDivertRuntimeDir) {
            $WinDivertRuntimeDir = $runtime
            if (!(Test-Path -LiteralPath (Join-Path $runtime 'WinDivert64.sys'))) {
                $WinDivertRuntimeDir = Join-Path $root 'third_party\windivert\x64'
            }
        }
        if (!(Test-Path -LiteralPath $WinDivertRuntimeDir -PathType Container)) {
            throw 'Pass -WinDivertRuntimeDir with the x64 WinDivert 2.2.2-A DLL and driver from a trusted, readable source.'
        }
        foreach ($name in $runtimeHashes.Keys) {
            Assert-Hash (Join-Path $WinDivertRuntimeDir $name) $runtimeHashes[$name]
        }
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $WinDivertRuntimeDir 'WinDivert64.sys')
        if ($signature.Status -ne 'Valid') { throw "Invalid WinDivert driver signature: $($signature.Status)" }
        Copy-WinDivertRuntime $WinDivertRuntimeDir $runtime
        # When Defender is active, use a standard scan on the staged copy.
        # Other antivirus products continue to enforce their own policy.
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if ($status.AntivirusEnabled) {
                $scanner = Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 1
                if (!$scanner) { throw 'Active Defender scanner was not found.' }
                foreach ($name in $runtimeHashes.Keys) {
                    $path = Join-Path $runtime $name
                    & $scanner.FullName -Scan -ScanType 3 -File $path
                    if ($LASTEXITCODE -ne 0) { throw "Defender did not accept $path (exit $LASTEXITCODE)." }
                    Assert-Hash $path $runtimeHashes[$name]
                }
            }
        }
    }

    Invoke-Msys @'
STRONGSWAN_TAG=6.0.6 WINTUN_VERSION=0.14.1 WINDIVERT_VERSION=2.2.2 PATH="/usr/bin:$PATH" bash scripts/fetch-deps.sh --headers-only
'@
    $wintun = Join-Path $root 'third_party\wintun\bin\amd64\wintun.dll'
    $wintunHash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    Assert-Hash $wintun $wintunHash
    if ((Get-AuthenticodeSignature -LiteralPath $wintun).Status -ne 'Valid') {
        throw "Invalid Wintun signature: $wintun"
    }
    # SHA256 of the package verified with the MSYS2 distribution OpenPGP
    # keyring. Keep the version aligned with .github/workflows/build.yml.
    Invoke-Msys @'
pin=build/openssl-3.6.5
package="$pin/openssl.pkg.tar.zst"
sum=389d1af21e99223d9e2cd32d4c073131b276da85be7636bd8d23571f6938864f
mkdir -p "$pin"
if ! printf '%s  %s\n' "$sum" "$package" | sha256sum -c --status; then
    /usr/bin/curl -fsSL -o "$package.download" https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-openssl-3.6.5-1-any.pkg.tar.zst
    printf '%s  %s\n' "$sum" "$package.download" | sha256sum -c
    mv -f "$package.download" "$package"
fi
if [[ "$(cat "$pin/.package-sha256" 2>/dev/null || true)" != "$sum" ||
      ! -f "$pin/mingw64/include/openssl/opensslv.h" ||
      ! -f "$pin/mingw64/lib/libcrypto.dll.a" ||
      ! -f "$pin/mingw64/bin/libcrypto-3-x64.dll" ||
      ! -f "$pin/mingw64/lib/ossl-modules/legacy.dll" ]]; then
    rm -f "$pin/.package-sha256"
    bsdtar -xf "$package" -C "$pin" mingw64
    printf '%s\n' "$sum" > "$pin/.package-sha256"
fi
DHC_OPENSSL_FINGERPRINT="$sum" DHC_OPENSSL_ROOT="$PWD/$pin/mingw64" DHC_INCREMENTAL=1 DHC_WINDIVERT_SDK_ONLY=1 bash scripts/build-charon.sh
'@

    $openssl = Join-Path $build 'openssl-3.6.5\mingw64\bin\libcrypto-3-x64.dll'
    $opensslHash = (Get-FileHash -LiteralPath $openssl -Algorithm SHA256).Hash
    foreach ($output in 'bin\charon-svc.exe', 'sbin\swanctl.exe') {
        if (!(Test-Path -LiteralPath (Join-Path $backend $output) -PathType Leaf)) {
            throw "Missing backend binary: $output"
        }
    }
    foreach ($dir in 'bin', 'sbin') {
        $library = Join-Path $backend "$dir\libstrongswan-0.dll"
        $imports = & $objdump -p $library
        if ($LASTEXITCODE -ne 0 -or !($imports -match 'DLL Name:\s+libcrypto-3-x64\.dll')) {
            throw "Expected OpenSSL 3 import missing: $library"
        }
        Assert-Hash (Join-Path $backend "$dir\libcrypto-3-x64.dll") $opensslHash
    }
    $provider = 'lib\ossl-modules\legacy.dll'
    $pinnedProvider = Join-Path $build "openssl-3.6.5\mingw64\$provider"
    Assert-Hash (Join-Path $backend $provider) (Get-FileHash -LiteralPath $pinnedProvider -Algorithm SHA256).Hash
    Assert-Hash (Join-Path $backend 'bin\wintun.dll') $wintunHash
    if ($Mode -eq 'BackendOnly') { return }

    Invoke-Msys @'
cmake -S . -B build -G "MinGW Makefiles" \
    -DCMAKE_MAKE_PROGRAM="$(cygpath -am /mingw64/bin/mingw32-make.exe)" \
    -DCMAKE_C_COMPILER="$(cygpath -am /mingw64/bin/gcc.exe)" \
    -DCMAKE_CXX_COMPILER="$(cygpath -am /mingw64/bin/g++.exe)" \
    -DBASH_EXECUTABLE="$(cygpath -am /usr/bin/bash.exe)" \
    -DSWAN_BUILD_GUI=ON -DSWAN_BUILD_PLUGIN=OFF \
    -DSWAN_BUILD_SPIKE=ON -DSWAN_BUILD_WINDIVERT_SPIKE=ON \
    -DWINDIVERT_RUNTIME_DIR="$(cygpath -am build/windivert-runtime)"
cmake --build build --parallel "$DHC_BUILD_JOBS"
'@
    Copy-WinDivertRuntime $runtime (Join-Path $backend 'bin')
    Copy-WinDivertRuntime $runtime (Join-Path $build 'src\windivert-spike')
    $gui = Join-Path $build 'src\gui'
    foreach ($file in 'dhc-vpn.exe', 'Qt6Core.dll', 'Qt6Gui.dll', 'Qt6Widgets.dll', 'Qt6Svg.dll', 'platforms\qwindows.dll') {
        if (!(Test-Path -LiteralPath (Join-Path $gui $file) -PathType Leaf)) {
            throw "Missing Qt build output: $file"
        }
    }
    Write-Host "Full build: $gui\dhc-vpn.exe"

    if ($Mode -eq 'Release') {
        $portableDotnet = Join-Path $build 'dotnet8'
        if (Test-Path -LiteralPath (Join-Path $portableDotnet 'dotnet.exe') -PathType Leaf) {
            $env:DOTNET_ROOT = $portableDotnet
            $env:PATH = "$portableDotnet;$env:PATH"
        }
        $localWix = Join-Path $build 'wix'
        if (Test-Path -LiteralPath (Join-Path $localWix 'wix.exe') -PathType Leaf) {
            $env:PATH = "$localWix;$env:PATH"
        }
        if (!$Version) {
            $sha = & git rev-parse --short HEAD
            if ($LASTEXITCODE -ne 0) { throw 'Could not resolve Git commit for release version.' }
            $Version = "0.1.0-g$sha"
        }
        & (Join-Path $PSScriptRoot 'package.ps1') -Version $Version
        & (Join-Path $PSScriptRoot 'build-msi.ps1') -Version $Version
    }
}
finally {
    if ($buildLock) { $buildLock.Dispose() }
    Pop-Location
    foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name, $previousEnv[$name]) }
}
