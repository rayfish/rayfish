#!/usr/bin/env bash
# Install a pinned nfpm with SHA-256 verification, for the .deb and .rpm.
set -euo pipefail

version=2.49.2
bin_dir="${NFPM_BIN_DIR:-$HOME/.local/bin}"
if grep -q "$version" <<<"$(PATH="$bin_dir:$PATH" nfpm --version 2>/dev/null)"; then
    echo "nfpm $version already installed"
    exit 0
fi

case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)
        asset="nfpm_${version}_Linux_x86_64.tar.gz"
        expected_hash=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
        ;;
    Linux/aarch64 | Linux/arm64)
        asset="nfpm_${version}_Linux_arm64.tar.gz"
        expected_hash=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
        ;;
    *)
        echo "Unsupported host platform: $(uname -s)/$(uname -m)" >&2
        exit 1
        ;;
esac

url="https://github.com/goreleaser/nfpm/releases/download/v$version/$asset"
mkdir -p "$bin_dir"
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
archive="$tmp_dir/$asset"

for attempt in 1 2 3 4 5; do
    rm -f "$archive"
    if curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 "$url" -o "$archive"; then
        actual_hash=$(sha256sum "$archive" | cut -d ' ' -f 1)
        if [[ "$actual_hash" == "$expected_hash" ]]; then
            tar -xzf "$archive" -C "$tmp_dir" nfpm
            install -m 0755 "$tmp_dir/nfpm" "$bin_dir/nfpm"
            "$bin_dir/nfpm" --version
            exit 0
        fi
        echo "Attempt $attempt: nfpm checksum mismatch ($actual_hash != $expected_hash)" >&2
    else
        echo "Attempt $attempt: nfpm download failed" >&2
    fi
    if [[ "$attempt" -eq 5 ]]; then
        exit 1
    fi
    sleep $((attempt * 3))
done
