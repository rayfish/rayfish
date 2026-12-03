#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tools_dir="$repo_root/target/tools"
formatter="$tools_dir/ktlint-1.8.0"

if [ ! -f "$formatter" ]; then
    mkdir -p "$tools_dir"
    download=$(mktemp "$tools_dir/ktlint.XXXXXX")
    trap 'rm -f "$download"' EXIT
    expected_hash=a3fd620207d5c40da6ca789b95e7f823c54e854b7fade7f613e91096a3706d75
    attempt=1
    while :; do
        rm -f "$download"
        if curl -fsSL --connect-timeout 15 --max-time 120 \
            https://github.com/ktlint/ktlint/releases/download/1.8.0/ktlint -o "$download"; then
            actual_hash=$(shasum -a 256 "$download" | cut -d ' ' -f 1)
            if [ "$actual_hash" = "$expected_hash" ]; then
                break
            fi
            echo "Attempt $attempt: ktlint download checksum mismatch" >&2
        else
            echo "Attempt $attempt: ktlint download failed" >&2
        fi
        if [ "$attempt" -ge 5 ]; then
            exit 1
        fi
        sleep $((attempt * 3))
        attempt=$((attempt + 1))
    done
    chmod +x "$download"
    mv "$download" "$formatter"
    trap - EXIT
fi

"$formatter" --format --ignore-autocorrect-failures \
    "$repo_root/android/app/src/main/java/uniffi/ray_mobile/ray_mobile.kt"
