#!/usr/bin/env bash
# Build ray-linux-<arch>.AppImage, with a .sha256 sidecar, from an already-built
# static `ray` binary.
#
#   scripts/build-linux-appimage.sh <binary> <x86_64|aarch64> <out-dir>
#
# An AppImage is a small runtime with a squashfs image appended, so this needs
# only mksquashfs (squashfs-tools, with zstd) and the pinned runtime. Ship the
# musl binary: the AppImage then runs on every distro, glibc or not.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <binary> <x86_64|aarch64> <out-dir>" >&2
    exit 2
fi
binary=$(realpath "$1")
arch=$2
mkdir -p "$3"
out_dir=$(realpath "$3")

runtime_version=20251108
case "$arch" in
    x86_64) runtime_hash=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d ;;
    aarch64) runtime_hash=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444 ;;
    *)
        echo "unsupported architecture: $arch" >&2
        exit 2
        ;;
esac

cd "$(dirname "$0")/.."
stage=target/linux-appimage
app_dir=$stage/AppDir
rm -rf "$stage"
mkdir -p "$app_dir"
install -D -m 0755 "$binary" "$app_dir/usr/bin/ray"
ln -s usr/bin/ray "$app_dir/AppRun"
install -m 0644 packaging/linux/rayfish.desktop "$app_dir/rayfish.desktop"
install -m 0644 macos/Rayfish/Assets.xcassets/Logo.imageset/logo.png "$app_dir/rayfish.png"
ln -s rayfish.png "$app_dir/.DirIcon"

bash scripts/fetch-verified.sh "AppImage runtime" \
    "https://github.com/AppImage/type2-runtime/releases/download/$runtime_version/runtime-$arch" \
    "$runtime_hash" "$stage/runtime"
mksquashfs "$app_dir" "$stage/image.squashfs" -root-owned -noappend -comp zstd -quiet -no-progress

asset="ray-linux-$arch.AppImage"
cat "$stage/runtime" "$stage/image.squashfs" >"$out_dir/$asset"
chmod 0755 "$out_dir/$asset"
(cd "$out_dir" && sha256sum "$asset" >"$asset.sha256")
