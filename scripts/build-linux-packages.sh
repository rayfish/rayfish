#!/usr/bin/env bash
# Build Linux packages and SHA-256 sidecars from a static ray binary.
#
#   scripts/build-linux-packages.sh <binary> <version> <x86_64|aarch64> <out-dir>
#
# Ship the musl binary: it runs on every glibc, so one package covers Debian,
# Ubuntu, Fedora and RHEL alike. Needs nfpm (scripts/install-nfpm.sh).
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 <binary> <version> <x86_64|aarch64> <out-dir>" >&2
    exit 2
fi
binary=$(realpath "$1")
version=${2#v}
arch=$3
mkdir -p "$4"
out_dir=$(realpath "$4")

case "$arch" in
    x86_64) nfpm_arch=amd64 ;;
    aarch64) nfpm_arch=arm64 ;;
    *)
        echo "unsupported architecture: $arch" >&2
        exit 2
        ;;
esac

cd "$(dirname "$0")/.."
stage=target/linux-package
rm -rf "$stage"
mkdir -p "$stage"
install -m 0755 "$binary" "$stage/ray"
# The same unit `ray up` writes, pointed at the packaged binary.
sed 's|/usr/local/bin/ray|/usr/bin/ray|g' contrib/rayfish.service >"$stage/rayfish.service"

for packager in deb rpm; do
    asset="ray-linux-$arch.$packager"
    ARCH=$nfpm_arch VERSION=$version nfpm package \
        --config packaging/linux/nfpm.yaml \
        --packager "$packager" \
        --target "$out_dir/$asset"
    (cd "$out_dir" && sha256sum "$asset" >"$asset.sha256")
done

asset="rayfish-rootless-linux-$arch.deb"
ARCH=$nfpm_arch VERSION=$version nfpm package \
    --config packaging/linux/rootless.yaml \
    --packager deb \
    --target "$out_dir/$asset"
(cd "$out_dir" && sha256sum "$asset" >"$asset.sha256")
