#!/usr/bin/env bash
# fetch-verified.sh <name> <url> <sha256> <output>
# Download a pinned file, trying five times. Each try asks for a fresh URL:
# GitHub's release CDN intermittently answers signed redirects with status 618
# (jwt:expired). Fails, leaving no output, unless the SHA-256 matches.
set -euo pipefail
name=$1 url=$2 expected_hash=$3 output=$4

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

for attempt in 1 2 3 4 5; do
    if curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 120 "$url" -o "$output"; then
        actual_hash=$(sha256_file "$output")
        if [[ "$actual_hash" == "$expected_hash" ]]; then
            exit 0
        fi
        echo "Attempt $attempt: $name checksum mismatch ($actual_hash != $expected_hash)" >&2
    else
        echo "Attempt $attempt: $name download failed" >&2
    fi
    rm -f "$output"
    if [[ "$attempt" -lt 5 ]]; then
        sleep $((attempt * 3))
    fi
done
exit 1
