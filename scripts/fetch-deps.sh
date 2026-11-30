#!/usr/bin/env bash
#
# Fetch external dependencies into third_party/:
#   - strongSwan source (cloned from GitHub, pinned tag)
#   - Wintun SDK (DLL + header, binary package from wintun.net)
#   - WinDivert SDK (CI release archive, or upstream header with --headers-only)
#
# These are intentionally not committed to the repo — fetch-deps.sh
# reproducibly recreates them.
#
set -euo pipefail

case "${1:-}" in
    ""|--headers-only) ;;
    *) echo "Usage: $0 [--headers-only]" >&2; exit 2 ;;
esac

repo_root="$(cd "$(dirname "$0")/.." && pwd)"

STRONGSWAN_TAG="${STRONGSWAN_TAG:-6.0.6}"
WINTUN_VERSION="${WINTUN_VERSION:-0.14.1}"
WINDIVERT_VERSION="${WINDIVERT_VERSION:-2.2.2}"

# --- strongSwan ---
ss_dir="$repo_root/third_party/strongswan"
if [[ -d "$ss_dir/.git" ]]; then
    echo "==> strongSwan already present at $ss_dir"
else
    echo "==> clone strongSwan @ $STRONGSWAN_TAG"
    git clone -c core.autocrlf=false --depth=1 --branch "$STRONGSWAN_TAG" \
        https://github.com/strongswan/strongswan.git "$ss_dir"
fi

if [[ "$STRONGSWAN_TAG" == 6.0.6 && "$(git -C "$ss_dir" rev-parse HEAD)" !=         4d709df8b25fcf3cacb55cb4f28ab81014829ab1 ]]; then
    echo "Expected the upstream strongSwan 6.0.6 commit at $ss_dir" >&2
    exit 1
fi

check_hash() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

# --- Wintun ---
wt_dir="$repo_root/third_party/wintun"
wintun_valid() {
    [[ -f "$wt_dir/include/wintun.h" && -f "$wt_dir/bin/amd64/wintun.dll" ]] &&
        { [[ "$WINTUN_VERSION" != 0.14.1 ]] ||
          { check_hash 510a5984fbf73efd21a61ada60edfe05e1a38a77c8c47f6d62e0ab1cdbdd460f "$wt_dir/include/wintun.h" &&
            check_hash e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce "$wt_dir/bin/amd64/wintun.dll"; }; }
}
if wintun_valid; then
    echo "==> Wintun already present at $wt_dir"
else
    echo "==> download Wintun $WINTUN_VERSION"
    tmp="$repo_root/third_party/wintun.zip"
    curl -fsSL -o "$tmp" "https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip"
    if [[ "$WINTUN_VERSION" == 0.14.1 ]]; then
        printf '%s  %s\n' 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51 "$tmp" | sha256sum --check
    fi
    # The ZIP unpacks directly into third_party/ and creates wintun/
    ( cd "$repo_root/third_party" && unzip -q -o wintun.zip )
    rm -f "$tmp"
    wintun_valid
fi

# --- WinDivert ---
wd_dir="$repo_root/third_party/windivert"
windivert_runtime_valid() {
    [[ -f "$wd_dir/x64/WinDivert.dll" && -f "$wd_dir/x64/WinDivert64.sys" ]] &&
        { [[ "$WINDIVERT_VERSION" != 2.2.2 ]] ||
          { check_hash c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2 "$wd_dir/x64/WinDivert.dll" &&
            check_hash 8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2 "$wd_dir/x64/WinDivert64.sys"; }; }
}
if [[ "${1:-}" == "--headers-only" ]]; then
    if [[ "$WINDIVERT_VERSION" != "2.2.2" ]]; then
        echo "No pinned header checksum for WinDivert $WINDIVERT_VERSION" >&2
        exit 1
    fi
    header="$wd_dir/include/windivert.h"
    header_hash="5017a1768c1592fd664c0c2d3d2d30f81fad4ab98d322b1914c6f0a33fcacdf9"
    if ! printf '%s  %s\n' "$header_hash" "$header" | sha256sum --check --status; then
        mkdir -p "$wd_dir/include"
        tmp=$(mktemp "$wd_dir/include/windivert.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        /usr/bin/curl -fsSL -o "$tmp" \
            "https://raw.githubusercontent.com/basil00/WinDivert/v${WINDIVERT_VERSION}/include/windivert.h"
        printf '%s  %s\n' "$header_hash" "$tmp" | sha256sum --check
        mv -f "$tmp" "$header"
    fi
    echo "==> WinDivert $WINDIVERT_VERSION compile header at $header"
elif [[ -f "$wd_dir/include/windivert.h" ]] && windivert_runtime_valid; then
    echo "==> WinDivert already present at $wd_dir"
else
    echo "==> download WinDivert $WINDIVERT_VERSION"
    mkdir -p "$wd_dir"
    tmp=$(mktemp "$wd_dir/windivert.XXXXXX.zip")
    trap 'rm -f "$tmp"' EXIT
    curl -fsSL -o "$tmp" \
        "https://github.com/basil00/WinDivert/releases/download/v${WINDIVERT_VERSION}/WinDivert-${WINDIVERT_VERSION}-A.zip"
    if [[ "$WINDIVERT_VERSION" == 2.2.2 ]]; then
        # Pinned archive from the upstream 2.2.2-A GitHub release.
        printf '%s  %s\n' 63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15 "$tmp" | sha256sum --check
    fi
    bsdtar -xf "$tmp" --strip-components 1 -C "$wd_dir"
    for file in include/windivert.h x64/WinDivert.dll x64/WinDivert64.sys; do
        test -f "$wd_dir/$file"
    done
    windivert_runtime_valid
fi

echo
echo "DONE."
echo "  strongSwan: $ss_dir"
echo "  Wintun:     $wt_dir"
echo "  WinDivert:  $wd_dir"
