#!/usr/bin/env bash
# Install a pinned prebuilt cargo-ndk with SHA-256 verification and fresh-URL
# retries. GitHub's release CDN intermittently answers signed redirects with
# status 618 (jwt:expired), which cargo-binstall does not retry from github.com.
set -euo pipefail

version=4.1.2
bin_dir="${CARGO_HOME:-$HOME/.cargo}/bin"
if PATH="$bin_dir:$PATH" cargo ndk --version 2>/dev/null | grep -qxF "cargo-ndk $version"; then
    echo "cargo-ndk $version already installed"
    exit 0
fi

case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)
        asset="cargo-ndk-x86_64-unknown-linux-musl-v$version.tgz"
        expected_hash=dc148bebbfcd7d5355e9858530d5a69c20ce69cf3268c54b9f63c60cb4c9a966
        ;;
    Linux/aarch64 | Linux/arm64)
        asset="cargo-ndk-aarch64-unknown-linux-musl-v$version.tgz"
        expected_hash=2d9f4f28f797ee98a97a5b760197e4e64f2ce2967d716cf57c69ad01f4ed72ba
        ;;
    Darwin/arm64)
        asset="cargo-ndk-aarch64-apple-darwin-v$version.tgz"
        expected_hash=76d87f5f1bbbbe3980b979f7d1bdef00849dde11c669be243223942b296f5006
        ;;
    Darwin/x86_64)
        asset="cargo-ndk-x86_64-apple-darwin-v$version.tgz"
        expected_hash=ea30f5e7898ce0b1c7af89e0a2dd2db61c494d81ad1b36284f74f1ab5fd85956
        ;;
    *)
        echo "Unsupported host platform: $(uname -s)/$(uname -m)" >&2
        exit 1
        ;;
esac

url="https://github.com/bbqsrc/cargo-ndk/releases/download/v$version/$asset"
mkdir -p "$bin_dir"

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
archive="$tmp_dir/$asset"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

for attempt in 1 2 3 4 5; do
    rm -f "$archive"
    if curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 "$url" -o "$archive"; then
        actual_hash=$(sha256_file "$archive")
        if [[ "$actual_hash" == "$expected_hash" ]]; then
            tar -xzf "$archive" --strip-components=1 -C "$bin_dir"
            PATH="$bin_dir:$PATH" cargo ndk --version
            exit 0
        fi
        echo "Attempt $attempt: cargo-ndk checksum mismatch ($actual_hash != $expected_hash)" >&2
    else
        echo "Attempt $attempt: cargo-ndk download failed" >&2
    fi
    if [[ "$attempt" -eq 5 ]]; then
        exit 1
    fi
    sleep $((attempt * 3))
done
