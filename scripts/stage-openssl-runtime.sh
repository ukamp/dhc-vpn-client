#!/usr/bin/env bash
set -euo pipefail

prefix="${1:?usage: stage-openssl-runtime.sh PREFIX MINGW_ROOT}"
mingw_root="${2:?missing MinGW root}"
legacy="$mingw_root/lib/ossl-modules/legacy.dll"

crypto_import() {
    objdump -p "$1" | awk '/DLL Name: libcrypto-[^ ]*\.dll$/ {print $3}'
}

crypto="$(crypto_import "$prefix/bin/libstrongswan-0.dll")"
if [[ ! "$crypto" =~ ^libcrypto-[a-zA-Z0-9.-]+\.dll$ ||
      ! -f "$mingw_root/bin/$crypto" || ! -f "$legacy" ]]; then
    echo "ERROR: matching MinGW OpenSSL runtime or Legacy Provider missing" >&2
    exit 1
fi
if [[ "$(crypto_import "$legacy")" != "$crypto" ]]; then
    echo "ERROR: the OpenSSL Legacy Provider imports a different libcrypto" >&2
    exit 1
fi

for dir in bin sbin; do
    cp -f "$mingw_root/bin/$crypto" "$prefix/$dir/"
done
mkdir -p "$prefix/lib/ossl-modules"
cp -f "$legacy" "$prefix/lib/ossl-modules/"
