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

bash "$(dirname "$0")/fetch-verified.sh" nfpm "$url" "$expected_hash" "$archive"
tar -xzf "$archive" -C "$tmp_dir" nfpm
install -m 0755 "$tmp_dir/nfpm" "$bin_dir/nfpm"
"$bin_dir/nfpm" --version
