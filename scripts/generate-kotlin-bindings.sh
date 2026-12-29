#!/bin/sh
# Regenerate and format the checked-in UniFFI Kotlin bindings for ray-mobile.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
case "$(uname -s)" in
    Darwin) library=target/debug/libray_mobile.dylib ;;
    *) library=target/debug/libray_mobile.so ;;
esac
cargo -q build -p ray-mobile
cargo -q run -p ray-mobile --bin uniffi-bindgen -- generate --library "$library" \
    --language kotlin --out-dir android/app/src/main/java --no-format

tools_dir="$repo_root/target/tools"
formatter="$tools_dir/ktlint-1.8.0"

if [ ! -f "$formatter" ]; then
    mkdir -p "$tools_dir"
    download=$(mktemp "$tools_dir/ktlint.XXXXXX")
    trap 'rm -f "$download"' EXIT
    bash "$repo_root/scripts/fetch-verified.sh" ktlint \
        https://github.com/ktlint/ktlint/releases/download/1.8.0/ktlint \
        a3fd620207d5c40da6ca789b95e7f823c54e854b7fade7f613e91096a3706d75 "$download"
    chmod +x "$download"
    mv "$download" "$formatter"
    trap - EXIT
fi

"$formatter" --format --ignore-autocorrect-failures \
    "$repo_root/android/app/src/main/java/uniffi/ray_mobile/ray_mobile.kt"
