target := "x86_64-unknown-linux-gnu"
musl_target := "x86_64-unknown-linux-musl"
# Cross builds keep their own target dir, for the same reason `android-check`
# does: the cross image (Ubuntu 22.04) cannot execute build scripts a modern
# host compiled, so sharing `target/` fails on a glibc version mismatch the
# moment anyone runs a native `just release` first.
cross_dir := "target/cross"
binary := "ray"
user := "root"

# Host cdylib extension for the UniFFI bindgen `--library` input.
lib_ext := if os() == "macos" { "dylib" } else { "so" }

# Build the Rust workspace and the Android APK.
build: apk
    cargo -q build

# Needs cargo-ndk, the android rust targets, and a JDK 17 (set JAVA_HOME if the
# `java` on PATH isn't 17). Gradle only rebuilds the .so, so we regen bindings.

# Regenerate the UniFFI Kotlin bindings and assemble the Android debug APK.
apk:
    cargo -q build -p ray-mobile
    cargo -q run -p ray-mobile --bin uniffi-bindgen -- generate --library target/debug/libray_mobile.{{lib_ext}} --language kotlin --out-dir android/app/src/main/java --no-format
    sh scripts/format-generated-kotlin.sh
    cd android && ./gradlew :app:assembleDebug
    @echo "APK: android/app/build/outputs/apk/debug/app-debug.apk"

# The sibling repos in this tree name this recipe `android`, so accept both.
alias android := apk

# Generate and open the native macOS app project. The app needs normal Xcode
# signing configuration before its system extension can run on a local Mac.
macos:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname)" != "Darwin" ]; then
        echo "just macos must run on macOS" >&2
        exit 1
    fi
    if ! command -v xcodegen >/dev/null; then
        if ! command -v brew >/dev/null; then
            echo "XcodeGen is required. Install Homebrew, then run just macos again." >&2
            exit 1
        fi
        brew install xcodegen
    fi
    xcodegen generate --spec macos/project.yml --project macos
    open macos/Rayfish.xcodeproj

# Regenerate the iOS Swift bindings from ray-mobile. Never hand-edit ios/Generated.
ios-bindings:
    cargo -q build -p ray-mobile --lib
    cargo -q run -p ray-mobile --bin uniffi-bindgen -- generate --library target/debug/libray_mobile.{{lib_ext}} --language swift --out-dir ios/Generated --no-format
    perl -0pi -e 's/[ \t]+$//mg; s/\n*\z/\n/' ios/Generated/*

# Build the iOS app for the simulator and run its UI walkthrough there. The
# node runs in the app process; packet tunnels need a device.
ios-sim device="iPhone 17 Pro":
    xcodegen generate --spec ios/project.yml --project ios
    xcodebuild -project ios/Rayfish.xcodeproj -scheme Rayfish -sdk iphonesimulator \
        -destination 'platform=iOS Simulator,name={{device}}' -derivedDataPath target/ios-derived \
        CODE_SIGNING_ALLOWED=NO RAYFISH_GIT_SHA=$(git rev-parse --short HEAD) test

# Generate and open the iOS project for a signed device build.
ios:
    xcodegen generate --spec ios/project.yml --project ios
    open ios/Rayfish.xcodeproj

# Build, install, and launch on a connected iPhone. Optional device ID or name.
[positional-arguments]
ios-run device="":
    bash ios/run-device.sh "$1"

# Test macOS legacy-service detection and migration without touching launchd.
macos-test:
    mkdir -p target/macos-tests
    xcrun swiftc macos/Shared/LegacyDaemon.swift macos/Tests/LegacyDaemonTests.swift -o target/macos-tests/migration-tests
    target/macos-tests/migration-tests

# Exercise concurrent provider messages, send failures, and request timeouts.
macos-ipc-test:
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/TunnelIPC.swift macos/Shared/ProviderReply.swift macos/Shared/ProviderMessage.swift macos/Tests/TunnelIPCTests.swift -o target/macos-tests/tunnel-ipc-tests
    target/macos-tests/tunnel-ipc-tests

# Test live menu updates and closing the dashboard without touching the VPN.
macos-ui-test: macos-network-test macos-controller-test
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/ProviderMessage.swift macos/Rayfish/App/RayfishTheme.swift macos/Rayfish/App/PeerRow.swift macos/Rayfish/App/FirewallView.swift macos/Rayfish/App/RayfishMenu.swift macos/Rayfish/App/RayfishWindow.swift macos/Rayfish/App/ShellCommandInstaller.swift macos/Tests/AppUITests.swift -o target/macos-tests/app-ui-tests
    target/macos-tests/app-ui-tests

# Exercise TunnelController and MockBackend flows without touching the VPN.
macos-controller-test:
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/ProviderMessage.swift macos/Shared/ProviderReply.swift macos/Shared/TunnelIPC.swift macos/Shared/LegacyDaemon.swift macos/Rayfish/App/RayfishTheme.swift macos/Rayfish/App/RayfishNotifications.swift macos/Rayfish/App/FileHandoff.swift macos/Rayfish/App/SSHHelper.swift macos/Rayfish/App/SystemExtensionInstaller.swift macos/Rayfish/App/TunnelPreferences.swift macos/Rayfish/App/TunnelBackend.swift macos/Rayfish/App/TunnelController.swift macos/Rayfish/App/FirewallView.swift macos/Rayfish/App/NetworkSheet.swift macos/Preview/MockBackend.swift macos/Tests/TunnelControllerTests.swift -o target/macos-tests/tunnel-controller-tests
    target/macos-tests/tunnel-controller-tests

# Check network form validation and persistent errors without the installed VPN.
macos-network-test:
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/ProviderMessage.swift macos/Rayfish/App/RayfishTheme.swift macos/Rayfish/App/NetworkSheet.swift macos/Tests/NetworkFormTests.swift -o target/macos-tests/network-form-tests
    target/macos-tests/network-form-tests

# Check notification deduplication and tunnel ownership without the installed VPN.
macos-notification-test:
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/ProviderMessage.swift macos/Shared/TunnelIPC.swift macos/Shared/ProviderReply.swift macos/Rayfish/App/RayfishNotifications.swift macos/Tests/NotificationTests.swift -o target/macos-tests/notification-tests
    target/macos-tests/notification-tests

# Check moving received files out of the extension's staging directory.
macos-handoff-test:
    mkdir -p target/macos-tests
    xcrun swiftc -parse-as-library macos/Shared/ProviderMessage.swift macos/Rayfish/App/FileHandoff.swift macos/Tests/FileHandoffTests.swift -o target/macos-tests/handoff-tests
    target/macos-tests/handoff-tests

# Build and open the ad-hoc preview app (mock backend; no Apple team or Rust build needed).
macos-preview:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname)" != Darwin ]]; then
        echo "just macos-preview must run on macOS" >&2
        exit 1
    fi
    arch=$(uname -m)
    xcodebuild -quiet -project macos/Rayfish.xcodeproj -scheme RayfishPreview -configuration Debug \
        -destination "platform=macOS,arch=$arch" ARCHS="$arch" ONLY_ACTIVE_ARCH=YES \
        -derivedDataPath target/macos-preview build
    if pgrep -x RayfishPreview >/dev/null; then
        osascript -e 'tell application id "com.rayfish.app.preview" to quit' || true
        for _ in {1..10}; do
            pgrep -x RayfishPreview >/dev/null || break
            sleep 0.2
        done
    fi
    app=target/macos-preview/Build/Products/Debug/RayfishPreview.app
    echo "Built $app"
    open "$app"

# Build a locally testable app with automatic Apple Development signing.
macos-dev:
    #!/usr/bin/env bash
    set -euo pipefail
    version=$(cargo pkgid -p rayfish)
    # pkgid omits `rayfish@` when the checkout directory is named rayfish.
    version=${version##*#}
    version=${version##*@}
    marketing_version=${version%%[-+]*}
    env CARGO_PROFILE_RELEASE_STRIP=none xcodebuild -quiet -project macos/Rayfish.xcodeproj -scheme Rayfish -configuration Debug -destination platform=macOS,arch=arm64 ARCHS=arm64 MARKETING_VERSION="$marketing_version" -derivedDataPath target/macos-development -allowProvisioningUpdates -allowProvisioningDeviceRegistration build

# Build an optimized app for this Mac with automatic Apple Development signing.
macos-release:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname)" != Darwin ]]; then
        echo "just macos-release must run on macOS" >&2
        exit 1
    fi
    arch=$(uname -m)
    version=$(cargo pkgid -p rayfish)
    # pkgid omits `rayfish@` when the checkout directory is named rayfish.
    version=${version##*#}
    version=${version##*@}
    marketing_version=${version%%[-+]*}
    team=${RAYFISH_DEVELOPMENT_TEAM:-}
    if [[ -z "$team" ]]; then
        installed_signature=$(codesign -dv --verbose=4 /Applications/Rayfish.app 2>&1 || true)
        if [[ "$installed_signature" =~ TeamIdentifier=([A-Z0-9]{10}) ]]; then
            team=${BASH_REMATCH[1]}
        else
            team=3D9W8F63CL
        fi
    fi
    if ! [[ "$team" =~ ^[A-Z0-9]{10}$ ]]; then
        echo "No signing team found; set RAYFISH_DEVELOPMENT_TEAM" >&2
        exit 1
    fi
    build_number=${RAYFISH_LOCAL_BUILD_NUMBER:-}
    if [[ -z "$build_number" ]]; then
        installed_build=$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' /Applications/Rayfish.app/Contents/Info.plist 2>/dev/null || true)
        if [[ "$installed_build" =~ ^[0-9]+$ ]]; then
            build_number=$((installed_build + 1))
        else
            build_number=15
        fi
    fi
    if ! [[ "$build_number" =~ ^[1-9][0-9]*$ ]]; then
        echo "RAYFISH_LOCAL_BUILD_NUMBER must be a positive integer" >&2
        exit 1
    fi
    env CARGO_PROFILE_RELEASE_STRIP=none xcodebuild -quiet -project macos/Rayfish.xcodeproj -scheme Rayfish -configuration LocalRelease -destination "platform=macOS,arch=$arch" ARCHS="$arch" ONLY_ACTIVE_ARCH=YES DEVELOPMENT_TEAM="$team" MARKETING_VERSION="$marketing_version" CURRENT_PROJECT_VERSION="$build_number" -derivedDataPath target/macos-local-release -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
    app=target/macos-local-release/Build/Products/LocalRelease/Rayfish.app
    codesign --verify --strict "$app"
    codesign --verify --strict "$app/Contents/Library/SystemExtensions/com.rayfish.app.tunnel.systemextension"
    echo "Built $app (build $build_number)"

# Build, install, and open the local Release app.
macos-release-install:
    just macos-release
    just macos-install

# Install an already-built local Release app.
macos-install:
    #!/usr/bin/env bash
    set -euo pipefail
    if pgrep -x Rayfish >/dev/null; then
        osascript -e 'tell application id "com.rayfish.app" to quit'
        for attempt in {1..20}; do
            if ! pgrep -x Rayfish >/dev/null; then
                break
            fi
            sleep 1
        done
        if pgrep -x Rayfish >/dev/null; then
            echo "Rayfish did not quit; close it before installing" >&2
            exit 1
        fi
    fi
    app=target/macos-local-release/Build/Products/LocalRelease/Rayfish.app
    codesign --verify --strict "$app"
    if [[ -w /Applications ]]; then
        ditto "$app" /Applications/Rayfish.app
    else
        sudo ditto "$app" /Applications/Rayfish.app
    fi
    open /Applications/Rayfish.app

# Check the actual signed release before installing it.
macos-validate app="target/macos/Build/Products/Release/Rayfish.app":
    xcrun swift macos/Tests/ValidateBundle.swift "{{app}}"

# Require Apple notarization before handing over a release for installation.
macos-assess app="target/macos/Build/Products/Release/Rayfish.app":
    spctl --assess --type execute --verbose=2 "{{app}}"
    codesign --verify --strict -R='notarized' "{{app}}/Contents/Library/SystemExtensions/com.rayfish.app.tunnel.systemextension"

# Compile the Android core for both APK ABIs without an NDK on this machine:
# cross builds it in a container (see cross/Dockerfile.android). Catches the
# `#[cfg(target_os = "android")]` code that no desktop build ever sees. `just
# apk` is still what produces an installable APK.
#
# The target dir is separate on purpose: cross's Android images are old enough
# (Ubuntu 16.04) that they cannot execute build scripts a modern host compiled,
# and sharing `target/` would have each run rebuild what the other just cached.
android-check:
    CARGO_TARGET_DIR=target/android cross -q build -p ray-mobile --target aarch64-linux-android
    CARGO_TARGET_DIR=target/android cross -q build -p ray-mobile --target x86_64-linux-android

release:
    cargo -q build --release

fmt:
    cargo fmt
    cargo clippy --all-targets --all-features -- -D warnings
    # cargo shear --fix # cargo install shear

# Format only the .rs files you have actually touched (modified or new).
#
# Use this mid-change instead of `just fmt`. `cargo fmt` always formats the
# whole crate, and `cargo fmt -- some/file.rs` does NOT narrow it: cargo passes
# every target to rustfmt and appends your paths, so unrelated files get
# rewritten and land in your diff. Calling rustfmt directly is the only way to
# scope it.
fmt-changed:
    #!/usr/bin/env bash
    set -euo pipefail
    files=$({ git diff --name-only HEAD -- '*.rs'; \
              git ls-files --others --exclude-standard -- '*.rs'; } | sort -u)
    if [ -z "$files" ]; then echo "no changed .rs files"; exit 0; fi
    echo "$files"
    # shellcheck disable=SC2086
    rustfmt --edition 2024 $files

cross:
    CARGO_TARGET_DIR={{cross_dir}} cross -q build --release --target {{target}}

# Static musl build: one binary that runs on any Linux regardless of glibc
# version (deps are musl-clean: ring + hickory, no C/dlopen dependencies).
cross-musl:
    CARGO_TARGET_DIR={{cross_dir}} cross -q build --release --target {{musl_target}}

# Build both the glibc and static-musl release binaries.
cross-all: cross cross-musl

# The restart is not redundant: with the service already running, `ray up` is
# only an IPC call, so it neither re-execs the new binary nor applies a
# start-time setting like ipv6-only. `up` first (it installs the unit when it
# is missing, and persists the flags), then restart onto the new binary.

# Install this checkout as the local daemon (args go to `ray up`, e.g. --ipv6-only).
local-dev *args:
    cargo -q build --release
    sudo install -m 755 target/release/{{binary}} /usr/local/bin/{{binary}}
    sudo {{binary}} up {{args}}
    sudo {{binary}} restart
    @echo "Installed /usr/local/bin/{{binary}} and restarted the local daemon"

deploy ip:
    CARGO_TARGET_DIR={{cross_dir}} cross -q build --release --target {{target}}
    just scp {{ip}}

# Copy an already-built release binary to a host + (re)start the daemon. No build.
# Use after `just cross` when deploying the same binary to several hosts.
scp ip:
    rsync -az --progress {{cross_dir}}/{{target}}/release/{{binary}} {{user}}@{{ if ip =~ ':' { '[' + ip + ']' } else { ip } }}:/tmp/
    ssh {{user}}@{{ip}} "getent group rayfish >/dev/null || groupadd rayfish && install -m 755 /tmp/{{binary}} /usr/local/bin/{{binary}} && (systemctl restart rayfish 2>/dev/null || {{binary}} up)"
    @echo "Deployed and installed daemon on {{ip}}"

deploy-dev ip:
    CARGO_TARGET_DIR={{cross_dir}} cross -q build --target {{target}}
    just scp-dev {{ip}}

# Debug counterpart of `scp`: copy an already-built debug binary, no build.
scp-dev ip:
    rsync -az --progress {{cross_dir}}/{{target}}/debug/{{binary}} {{user}}@{{ if ip =~ ':' { '[' + ip + ']' } else { ip } }}:/tmp/
    ssh {{user}}@{{ip}} "getent group rayfish >/dev/null || groupadd rayfish && install -m 755 /tmp/{{binary}} /usr/local/bin/{{binary}} && (systemctl restart rayfish 2>/dev/null || {{binary}} up)"
    @echo "Deployed and installed daemon on {{ip}} (debug build)"

check:
    cargo -q check

run *args:
    sudo cargo -q run -- {{args}}
