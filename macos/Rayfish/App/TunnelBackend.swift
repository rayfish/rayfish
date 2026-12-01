import Darwin
import Foundation
import NetworkExtension
import OSLog

/// Where the Rayfish control plane lives and how the app talks to it.
///
/// The shipping app uses `ExtensionBackend` to talk to `PacketTunnelProvider`
/// over NetworkExtension provider messages. Preview and test builds swap in an
/// in-process backend without touching system extensions or entitlements.
@MainActor
protocol TunnelBackend: AnyObject {
    /// Whether this backend relies on macOS system services: legacy launchd
    /// migration, `SMAppService` helpers and login items, notification
    /// authorization, and `/Library/...` file handoff staging.
    var supportsSystemServices: Bool { get }
    /// Whether the controller should connect automatically on startup even when
    /// no prior VPN session is active.
    var connectsOnStartup: Bool { get }

    func currentStatus() async throws -> NEVPNStatus
    func connect(
        onActivity: @escaping @MainActor (String?) -> Void,
        onStatus: @escaping @MainActor (NEVPNStatus) -> Void,
        isQuitting: @escaping @MainActor () -> Bool
    ) async throws
    func disconnect(onStatus: @escaping @MainActor (NEVPNStatus) -> Void) async throws
    func request(_ request: ProviderRequest) async throws -> ProviderResponse
}

/// Production backend backed by the signed `PacketTunnelProvider` system extension.
@MainActor
final class ExtensionBackend: TunnelBackend {
    let supportsSystemServices = true
    let connectsOnStartup = false

    func currentStatus() async throws -> NEVPNStatus {
        try await TunnelPreferences.load()?.connection.status ?? .disconnected
    }

    func connect(
        onActivity: @escaping @MainActor (String?) -> Void,
        onStatus: @escaping @MainActor (NEVPNStatus) -> Void,
        isQuitting: @escaping @MainActor () -> Bool
    ) async throws {
        let started = DispatchTime.now().uptimeNanoseconds
        onActivity("Activating the Rayfish network extension...")
        let installer = SystemExtensionInstaller(identifier: TunnelPreferences.providerIdentifier)
        installer.onNeedsUserApproval = {
            onActivity("Enable Rayfish Tunnel in System Settings > General > Login Items & Extensions > Network Extensions to continue.")
        }
        try await installer.install()
        RayfishLog.startup("extension activated", since: started, logger: RayfishLog.app)
        guard !isQuitting() else { return }
        onActivity("Connecting...")
        if let current = try await TunnelPreferences.load(),
           current.connection.status == .connected || current.connection.status == .connecting
               || current.connection.status == .reasserting,
           TunnelOwner.uid(in: (current.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration) != getuid() {
            try await disconnect(onStatus: onStatus)
            RayfishLog.startup("previous tunnel stopped", since: started, logger: RayfishLog.app)
        }
        let manager = try await TunnelPreferences.configured()
        RayfishLog.startup("tunnel preferences configured", since: started, logger: RayfishLog.app)
        guard !isQuitting() else { return }
        let monitor = TunnelConnectionMonitor(connection: manager.connection)
        if manager.connection.status != .connected && manager.connection.status != .connecting
            && manager.connection.status != .reasserting {
            try manager.connection.startVPNTunnel()
        }
        RayfishLog.startup("waiting for VPN connection", since: started, logger: RayfishLog.app)
        onStatus(.connecting)
        do {
            try await monitor.wait(onStatus: onStatus)
        } catch TunnelIPCError.unavailable {
            try await manager.connection.fetchLastDisconnectError()
            throw TunnelIPCError.unavailable
        }
    }

    func disconnect(onStatus: @escaping @MainActor (NEVPNStatus) -> Void) async throws {
        let started = DispatchTime.now().uptimeNanoseconds
        guard let manager = try await TunnelPreferences.load() else { return }
        RayfishLog.app.info("Requesting VPN disconnect")
        manager.connection.stopVPNTunnel()
        for _ in 0..<100 {
            let status = manager.connection.status
            onStatus(status)
            if status == .disconnected || status == .invalid {
                let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
                RayfishLog.app.info("VPN disconnected in \(elapsedMs) ms")
                return
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw TunnelIPCError.timedOut
    }

    func request(_ request: ProviderRequest) async throws -> ProviderResponse {
        try await TunnelIPC.request(request)
    }
}
