param(
    [Parameter(Mandatory)]
    [string]$WinDivertDll,
    [string]$MsysRoot = 'C:\msys64'
)

# Driverless tests. Build the Windows backend before running this script.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'third_party\strongswan'
$prefix = Join-Path $root 'build\charon-install'
$plugin = Join-Path $root 'src\plugin\kernel-wintun'
$gcc = Join-Path $MsysRoot 'mingw64\bin\gcc.exe'
$test = Join-Path $prefix "bin\esp-transport-test-$([Guid]::NewGuid().ToString('N')).exe"
$conf = [IO.Path]::GetTempFileName()
$previous = $env:STRONGSWAN_CONF
$previousPath = $env:PATH
try {
    Set-Content -LiteralPath $conf -Value '# Empty strongSwan test configuration' -Encoding ascii
    $env:STRONGSWAN_CONF = $conf
    $env:PATH = "$(Split-Path -Parent $gcc);$env:PATH"
    & $gcc -Wall -Wextra -Werror -Wno-format -Wno-unused-parameter '-mno-ms-bitfields' `
        -include "$src\config.h" "-I$src" "-I$src\src\libcharon" `
        "-I$src\src\libstrongswan" "-I$plugin" `
        "$PSScriptRoot\tests\esp-transport-ownership.c" `
        "-L$prefix\lib\ipsec" -lcharon -lstrongswan -o $test
    if ($LASTEXITCODE) { throw 'Building the ESP ownership tests failed.' }
    & $test
    if ($LASTEXITCODE) { throw 'ESP ownership tests failed.' }
    & python "$PSScriptRoot\tests\esp-transport-filter.py" $WinDivertDll
    if ($LASTEXITCODE) { throw 'WinDivert filter tests failed.' }
} finally {
    Remove-Item -LiteralPath $conf -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $test) { Remove-Item -LiteralPath $test }
    $env:STRONGSWAN_CONF = $previous
    $env:PATH = $previousPath
}
