import AppKit
import Combine
import Darwin
import Foundation
import Network
import NetworkExtension
import OSLog
import ServiceManagement

@MainActor
final class TunnelController: ObservableObject {
    private static let migrationCompletedKey = "legacyMigrationCompleted"
    private static let reconnectAfterUpdateKey = "reconnectAfterUpdate"
    private var didStart = false
    private var isRefreshing = false
    private var isQuitting = false
    private var pollingTask: Task<Void, Never>?
    private var machinesTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private let pathMonitor = NWPathMonitor()
    private let pathMonitorQueue = DispatchQueue(label: "com.rayfish.app.network-path")
    private var networkAvailable = false
    private var wantsConnection = false
    private var lastMachinesRefresh = Date.distantPast
    let notifications = RayfishNotifications()

    @Published var page: RayfishPage = .networks
    @Published var firewallScope: FirewallScope = .general
    @Published var firewallReturnToNetworks = false
    @Published private(set) var toastMessage: String?

    private let fileHandoff = FileHandoff()
    private var deliveredFiles: [FileHandoff.Delivered]
    private var deliveryTask: Task<Void, Never>?
    /// The last status from the extension, before `FileHandoff.present`.
    private var providerStatus: ProviderStatus?

    /// What the UI shows. Kept separate from `status` because assigning a
    /// `@Published` property inside its own `didSet` recurses until the
    /// stack overflows.
    @Published private var presentedStatus: ProviderStatus?

    var status: ProviderStatus? {
        get { presentedStatus }
        set {
            providerStatus = newValue
            presentedStatus = FileHandoff.present(newValue, delivered: deliveredFiles, incoming: fileHandoff.incoming)
            notifications.update(presentedStatus)
            deliverReceivedFiles()
        }
    }
    @Published private(set) var firewall: ProviderFirewallState?
    @Published private(set) var machines: [ProviderMachine] = []
    @Published private(set) var machinesError: String?
    @Published private(set) var isRefreshingMachines = false
    @Published var error: String? {
        didSet {
            if let error, error != oldValue { RayfishLog.app.error("\(error, privacy: .public)") }
        }
    }
    @Published var isLoading = false
    @Published private(set) var receivingFileIDs: Set<UInt64> = []
    @Published var activity: String?
    @Published private(set) var launchAtLoginEnabled = false
    @Published private(set) var connectionStatus: NEVPNStatus = .disconnected {
        didSet {
            if connectionStatus != oldValue {
                RayfishLog.app.info("VPN state: \(self.connectionLabel, privacy: .public)")
            }
        }
    }

    var isConnected: Bool { connectionStatus == .connected }
    var connectionLabel: String {
        switch connectionStatus {
        case .connected: "connected"
        case .connecting, .reasserting: "connecting"
        case .disconnecting: "disconnecting"
        default: "disconnected"
        }
    }

    init() {
        deliveredFiles = fileHandoff.savedDelivered()
    }

    deinit {
        deliveryTask?.cancel()
        pollingTask?.cancel()
        machinesTask?.cancel()
        reconnectTask?.cancel()
        toastTask?.cancel()
        pathMonitor.cancel()
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: 2_200_000_000) }
            catch { return }
            self?.toastMessage = nil
        }
    }

    func copyToClipboard(_ value: String, label: String = "Copied") {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        showToast(label)
    }

    func openFirewall(for network: String? = nil) {
        if let network {
            firewallReturnToNetworks = page == .networks
            firewallScope = .network(network)
        } else {
            firewallReturnToNetworks = false
            firewallScope = .general
        }
        page = .firewall
    }

    func startup() async {
        guard !didStart else { return }
        didStart = true
        let started = DispatchTime.now().uptimeNanoseconds
        startNetworkMonitoring()
        Task { await notifications.requestAuthorization() }
        refreshLaunchAtLogin()
        RayfishLog.app.info("Starting Rayfish build \(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown", privacy: .public)")
        do {
            let manager = try await TunnelPreferences.load()
            RayfishLog.startup("initial preferences loaded", since: started, logger: RayfishLog.app)
            let needsImport = LegacyDaemon.isInstalled
                && !UserDefaults.standard.bool(forKey: Self.migrationCompletedKey)
            let reconnectAfterUpdate = UserDefaults.standard.bool(forKey: Self.reconnectAfterUpdateKey)
            UserDefaults.standard.removeObject(forKey: Self.reconnectAfterUpdateKey)
            wantsConnection = reconnectAfterUpdate || needsImport || launchAtLoginEnabled
                || manager?.connection.status == .connected
                || manager?.connection.status == .connecting
                || manager?.connection.status == .reasserting
            if wantsConnection {
                // Activation replaces an older extension before using its command service.
                await connect()
            } else {
                await refresh()
            }
        } catch { self.error = error.localizedDescription }
        // Closing a window does not stop status updates for the menu bar.
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                let isReceiving = self?.receivingFileIDs.isEmpty == false
                    || self?.status?.files?.contains(where: { $0.state == .transferring }) == true
                do { try await Task.sleep(nanoseconds: isReceiving ? 1_000_000_000 : 3_000_000_000) }
                catch { return }
                await self?.refresh()
            }
        }
    }

    private func startNetworkMonitoring() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let available = path.status == .satisfied
            Task { @MainActor [weak self] in
                self?.networkAvailabilityChanged(available)
            }
        }
        pathMonitor.start(queue: pathMonitorQueue)
    }

    private func networkAvailabilityChanged(_ available: Bool) {
        guard networkAvailable != available else { return }
        networkAvailable = available
        if available {
            scheduleReconnect()
        } else {
            reconnectTask?.cancel()
            reconnectTask = nil
        }
    }

    private func scheduleReconnect() {
        guard wantsConnection, networkAvailable, !isQuitting,
              !isConnected, reconnectTask == nil else { return }
        reconnectTask = Task { [weak self] in
            defer { self?.reconnectTask = nil }
            for delay in [1, 2, 4, 8, 15, 30] {
                do { try await Task.sleep(for: .seconds(delay)) }
                catch { return }
                guard let self, self.wantsConnection, self.networkAvailable,
                      !self.isQuitting else { return }
                let current = (try? await TunnelPreferences.load())?.connection.status ?? .disconnected
                self.connectionStatus = current
                if current == .connected || current == .connecting || current == .reasserting {
                    return
                }
                RayfishLog.app.info("Network is available, retrying VPN connection")
                await self.connect()
                if self.isConnected { return }
            }
        }
    }

    func refresh() async {
        guard !isLoading, !isRefreshing, !isQuitting else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        do {
            let manager = try await TunnelPreferences.load()
            guard !isLoading, !isQuitting else { return }
            connectionStatus = manager?.connection.status ?? .disconnected
            guard isConnected else { status = nil; firewall = nil; clearMachines(); return }
            let response = try await TunnelIPC.request(ProviderRequest(action: .status))
            guard !isLoading, !isQuitting else { return }
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            if status?.needsTCPHelper == true { try SSHHelper.register() }
            error = status?.needsTCPHelper == true ? SSHHelper.approvalMessage : nil
            if Date().timeIntervalSince(lastMachinesRefresh) >= 30 { refreshMachines() }
        } catch {
            if !isLoading, !isQuitting { self.error = error.localizedDescription }
        }
    }

    func connect() async {
        wantsConnection = true
        guard !isLoading, !isQuitting else { return }
        let started = DispatchTime.now().uptimeNanoseconds
        RayfishLog.app.info("Starting VPN connection attempt")
        isLoading = true
        error = nil
        activity = "Activating the Rayfish network extension..."
        defer { isLoading = false; activity = nil }
        do {
            let installer = SystemExtensionInstaller(identifier: TunnelPreferences.providerIdentifier)
            installer.onNeedsUserApproval = { [weak self] in
                self?.activity = "Enable Rayfish Tunnel in System Settings > General > Login Items & Extensions > Network Extensions to continue."
            }
            try await installer.install()
            RayfishLog.startup("extension activated", since: started, logger: RayfishLog.app)
            guard !isQuitting else { return }
            activity = "Connecting..."
            if let current = try await TunnelPreferences.load(),
               current.connection.status == .connected || current.connection.status == .connecting
                   || current.connection.status == .reasserting,
               TunnelOwner.uid(in: (current.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration) != getuid() {
                try await stopTunnel()
                RayfishLog.startup("previous tunnel stopped", since: started, logger: RayfishLog.app)
            }
            let manager = try await TunnelPreferences.configured()
            RayfishLog.startup("tunnel preferences configured", since: started, logger: RayfishLog.app)
            guard !isQuitting else { return }
            let monitor = TunnelConnectionMonitor(connection: manager.connection)
            if manager.connection.status != .connected && manager.connection.status != .connecting
                && manager.connection.status != .reasserting {
                try manager.connection.startVPNTunnel()
            }
            RayfishLog.startup("waiting for VPN connection", since: started, logger: RayfishLog.app)
            connectionStatus = .connecting
            do {
                try await monitor.wait(onStatus: { self.connectionStatus = $0 })
            } catch TunnelIPCError.unavailable {
                try await manager.connection.fetchLastDisconnectError()
                throw TunnelIPCError.unavailable
            }
            guard !isQuitting else { return }
            RayfishLog.startup("VPN connected", since: started, logger: RayfishLog.app)
            let response = try await TunnelIPC.request(ProviderRequest(action: .status))
            RayfishLog.startup("initial status received", since: started, logger: RayfishLog.app)
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            if status?.needsTCPHelper == true {
                try SSHHelper.register(openSettings: true)
                error = SSHHelper.approvalMessage
            }
            refreshMachines()
            UserDefaults.standard.set(true, forKey: Self.migrationCompletedKey)
            RayfishLog.startup("connection ready", since: started, logger: RayfishLog.app)
        } catch {
            guard !isQuitting else { return }
            RayfishLog.startup("connection attempt failed", since: started, logger: RayfishLog.app)
            self.error = error.localizedDescription
            connectionStatus = (try? await TunnelPreferences.load())?.connection.status ?? .disconnected
            scheduleReconnect()
        }
    }

    func disconnect() async {
        wantsConnection = false
        reconnectTask?.cancel()
        reconnectTask = nil
        guard !isLoading else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            try await stopTunnel()
            error = nil
        } catch { self.error = error.localizedDescription }
    }

    func prepareToQuit(forUpdate: Bool = false) async -> Bool {
        let resumeConnection = wantsConnection
        isQuitting = true
        wantsConnection = false
        reconnectTask?.cancel()
        reconnectTask = nil
        RayfishLog.app.info("Disconnecting before quit")
        do {
            try await stopTunnel()
            if forUpdate {
                UserDefaults.standard.set(resumeConnection, forKey: Self.reconnectAfterUpdateKey)
            }
            pollingTask?.cancel()
            return true
        } catch {
            isQuitting = false
            wantsConnection = resumeConnection
            scheduleReconnect()
            self.error = "Could not disconnect before quitting: \(error.localizedDescription)"
            return false
        }
    }

    private func stopTunnel() async throws {
        clearMachines()
        let started = DispatchTime.now().uptimeNanoseconds
        guard let manager = try await TunnelPreferences.load() else { return }
        RayfishLog.app.info("Requesting VPN disconnect")
        manager.connection.stopVPNTunnel()
        for _ in 0..<100 {
            connectionStatus = manager.connection.status
            if connectionStatus == .disconnected || connectionStatus == .invalid {
                status = nil
                firewall = nil
                let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
                RayfishLog.app.info("VPN disconnected in \(elapsedMs) ms")
                return
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw TunnelIPCError.timedOut
    }

    func create(name: String?, hostname: String?, group: String? = nil) async -> Bool {
        let before = Set(status?.networks.map(\.name) ?? [])
        guard await perform(ProviderRequest(action: .create, name: name, hostname: hostname)) != nil else { return false }
        if let group = group?.trimmingCharacters(in: .whitespacesAndNewlines), !group.isEmpty {
            let createdName = name ?? status?.networks.first(where: { !before.contains($0.name) })?.name
            if let createdName {
                _ = await perform(ProviderRequest(action: .setNetworkGroup, group: group, network: createdName))
            }
        }
        return true
    }

    func join(code: String, hostname: String?, group: String? = nil) async -> Bool {
        let before = Set(status?.networks.map(\.name) ?? [])
        guard await perform(ProviderRequest(action: .join, code: code, hostname: hostname)) != nil else { return false }
        if let group = group?.trimmingCharacters(in: .whitespacesAndNewlines), !group.isEmpty,
           let joinedName = status?.networks.first(where: { !before.contains($0.name) })?.name {
            _ = await perform(ProviderRequest(action: .setNetworkGroup, group: group, network: joinedName))
        }
        return true
    }

    func createNetworkGroup(name: String, networks: [String] = []) async -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        guard await perform(ProviderRequest(action: .createNetworkGroup, name: trimmed)) != nil else { return false }
        for net in networks {
            _ = await perform(ProviderRequest(action: .setNetworkGroup, group: trimmed, network: net))
        }
        showToast(networks.isEmpty ? "Created group \"\(trimmed)\"" : "Created \"\(trimmed)\" with \(networks.count) network\(networks.count == 1 ? "" : "s")")
        return true
    }

    func renameNetworkGroup(name: String, newName: String) async -> Bool {
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let ok = await perform(ProviderRequest(action: .renameNetworkGroup, name: name, newName: trimmed)) != nil
        if ok { showToast("Renamed group to \"\(trimmed)\"") }
        return ok
    }

    func deleteNetworkGroup(name: String) async {
        if await perform(ProviderRequest(action: .deleteNetworkGroup, name: name)) != nil {
            showToast("Deleted group \"\(name)\"")
        }
    }

    func setNetworkGroup(network: String, group: String?) async {
        let trimmed = group?.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = (trimmed?.isEmpty == false) ? trimmed : nil
        if await perform(ProviderRequest(action: .setNetworkGroup, group: target, network: network)) != nil {
            if let target {
                showToast("Moved \(network) to \(target)")
            } else {
                showToast("Removed \(network) from group")
            }
        }
    }

    func assignNetworksToGroup(group: String, selected: Set<String>) async {
        let allNets = status?.networks ?? []
        var changed = false
        for net in allNets {
            let wasIn = net.group?.caseInsensitiveCompare(group) == .orderedSame
            let nowIn = selected.contains(net.name)
            if nowIn && !wasIn {
                _ = await perform(ProviderRequest(action: .setNetworkGroup, group: group, network: net.name))
                changed = true
            } else if !nowIn && wasIn {
                _ = await perform(ProviderRequest(action: .setNetworkGroup, group: nil, network: net.name))
                changed = true
            }
        }
        if changed { showToast("Updated \"\(group)\"") }
    }

    func invite(network: String) async -> String? {
        await perform(ProviderRequest(action: .invite, name: network))?.inviteCode
    }

    func leave(network: String) async {
        _ = await perform(ProviderRequest(action: .leave, name: network))
    }

    func setHostname(network: String, hostname: String) async {
        _ = await perform(ProviderRequest(action: .setHostname, name: network, hostname: hostname))
    }

    func accept(request: ProviderJoinRequest) async {
        _ = await perform(ProviderRequest(action: .acceptRequest, name: request.network, id: request.id))
    }

    func deny(request: ProviderJoinRequest) async {
        _ = await perform(ProviderRequest(action: .denyRequest, name: request.network, id: request.id))
    }

    func refreshMachines() {
        guard isConnected, !isQuitting, machinesTask == nil else { return }
        isRefreshingMachines = true
        machinesTask = Task { [weak self] in
            do {
                let response = try await TunnelIPC.request(ProviderRequest(action: .machines))
                guard !Task.isCancelled, let self, self.isConnected else { return }
                guard let machines = response.machines else { throw TunnelIPCError.noResponse }
                self.machines = machines.sorted { $0.hostname.localizedStandardCompare($1.hostname) == .orderedAscending }
                self.machinesError = nil
            } catch {
                guard !Task.isCancelled else { return }
                self?.machinesError = error.localizedDescription
            }
            self?.lastMachinesRefresh = Date()
            self?.isRefreshingMachines = false
            self?.machinesTask = nil
        }
    }

    private func clearMachines() {
        machinesTask?.cancel()
        machinesTask = nil
        machines = []
        machinesError = nil
        isRefreshingMachines = false
        lastMachinesRefresh = .distantPast
    }

    func setSetting(_ setting: ProviderSetting, enabled: Bool) async {
        if setting == .ssh, enabled {
            do { try SSHHelper.register(openSettings: true) }
            catch { self.error = error.localizedDescription; return }
        }
        guard await perform(ProviderRequest(action: .setSetting, setting: setting, enabled: enabled)) != nil else { return }
        if setting == .ssh, enabled { error = SSHHelper.approvalMessage }
    }

    func selectExitNode(network: String, peer: String?) async {
        _ = await perform(ProviderRequest(action: .selectExitNode, peer: peer, network: network))
    }

    func reconnect() async {
        await disconnect()
        guard connectionStatus == .disconnected || connectionStatus == .invalid else { return }
        await connect()
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        let service = SMAppService.mainApp
        do {
            if enabled {
                try service.register()
            } else {
                try service.unregister()
            }
            refreshLaunchAtLogin()
            if enabled, service.status == .requiresApproval {
                SMAppService.openSystemSettingsLoginItems()
            }
            error = nil
        } catch {
            refreshLaunchAtLogin()
            self.error = "Could not update Start at login: \(error.localizedDescription)"
        }
    }

    private func refreshLaunchAtLogin() {
        let status = SMAppService.mainApp.status
        launchAtLoginEnabled = status == .enabled || status == .requiresApproval
    }

    func connectPeer(id: String, hostname: String?) async -> String? {
        await perform(ProviderRequest(action: .connectPeer, hostname: hostname, id: id))?.message
    }

    func approveConnection(id: String) async {
        _ = await perform(ProviderRequest(action: .approveConnection, id: id))
    }

    func rejectConnection(id: String) async {
        _ = await perform(ProviderRequest(action: .rejectConnection, id: id))
    }

    func blockConnection(id: String) async {
        _ = await perform(ProviderRequest(action: .blockConnection, id: id))
    }

    func acceptInvitation(id: String) async {
        _ = await perform(ProviderRequest(action: .acceptInvitation, id: id))
    }

    func declineInvitation(id: String) async {
        _ = await perform(ProviderRequest(action: .declineInvitation, id: id))
    }

    func sendInvite(network: String, recipient: String) async -> String? {
        await perform(ProviderRequest(action: .sendInvite, name: network, peer: recipient))?.message
    }

    func setInboundPolicy(_ policy: ProviderInboundPolicy) async {
        _ = await perform(ProviderRequest(action: .setInboundPolicy, inboundPolicy: policy))
    }

    func blockPeer(_ peer: String) async {
        _ = await perform(ProviderRequest(action: .blockPeer, peer: peer))
    }

    func unblockPeer(_ peer: String) async {
        _ = await perform(ProviderRequest(action: .unblockPeer, peer: peer))
    }

    /// Accept `file` into `directory`. The extension cannot write to most of
    /// the user's folders, so it saves into a staging directory and
    /// `FileHandoff` moves the file on once it arrives.
    func acceptFile(_ file: ProviderFile, directory: URL, replace: Bool = false) async {
        guard !isLoading, !isQuitting, receivingFileIDs.insert(file.transferId).inserted else { return }
        defer { receivingFileIDs.remove(file.transferId) }
        error = nil
        let staging = await fileHandoff.stagingDirectory(for: directory, replace: replace)
        do {
            // Returns once the receive starts; status polling shows its progress.
            let response = try await TunnelIPC.request(ProviderRequest(action: .acceptFile, fileId: file.transferId,
                                                                      directory: staging.path, uid: getuid(), gid: getgid()))
            guard isConnected, !isQuitting else { return }
            status = response.status
        } catch TunnelIPCError.provider(let message) {
            await fileHandoff.forget(staging)
            self.error = message
        } catch {
            // A lost reply can leave a receive running with this destination.
            self.error = error.localizedDescription
        }
    }

    /// Move files the extension has finished saving to where they belong,
    /// then show them there.
    private func deliverReceivedFiles() {
        guard deliveryTask == nil else { return }
        deliveryTask = Task {
            let pass = await fileHandoff.deliver()
            deliveryTask = nil
            deliveredFiles = pass.delivered
            if let failure = pass.errors.first { error = failure }
            if pass.movedAny { status = providerStatus }
        }
    }

    func setFileAutoAccept(peer: String, allow: Bool) async -> Bool {
        await perform(ProviderRequest(action: .setFileAutoAccept, enabled: allow, peer: peer)) != nil
    }

    func rejectFile(_ file: ProviderFile) async {
        _ = await perform(ProviderRequest(action: .rejectFile, fileId: file.transferId))
    }

    func setSSHRule(_ rule: ProviderSSHRule, allow: Bool) async -> Bool {
        await perform(ProviderRequest(action: .setSSHRule, name: rule.network, id: rule.peer,
                                      enabled: allow, users: rule.users)) != nil
    }

    func loadFirewall() async {
        _ = await perform(ProviderRequest(action: .firewallShow))
    }

    func addFirewallRule(direction: String, action: String, protocolName: String,
                         port: String, peer: String?, network: String?) async -> Bool {
        let ok = await perform(ProviderRequest(action: .firewallAdd, direction: direction, ruleAction: action,
                                               protocolName: protocolName, port: port.isEmpty ? nil : port,
                                               peer: peer, network: network)) != nil
        if ok { showToast("Firewall rule added") }
        return ok
    }

    func removeFirewallRule(at index: UInt32) async {
        if await perform(ProviderRequest(action: .firewallRemove, ruleIndex: index)) != nil {
            showToast("Firewall rule removed")
        }
    }

    func setFirewallDefaultInbound(_ action: String) async {
        if await perform(ProviderRequest(action: .firewallSetDefault, ruleAction: action)) != nil {
            showToast("Inbound default set to \(action)")
        }
    }

    func setFirewallDefaultOutbound(_ action: String) async {
        if await perform(ProviderRequest(action: .firewallSetOutboundDefault, ruleAction: action)) != nil {
            showToast("Outbound default set to \(action)")
        }
    }

    func setFirewallEnabled(_ enabled: Bool) async {
        if await perform(ProviderRequest(action: .firewallSetEnabled, enabled: enabled)) != nil {
            showToast(enabled ? "Firewall resumed" : "Firewall paused")
        }
    }

    func setFirewallReject(_ reject: Bool) async {
        _ = await perform(ProviderRequest(action: .firewallSetReject, enabled: reject))
    }

    func acceptFirewallSuggestions(network: String) async {
        if await perform(ProviderRequest(action: .firewallAcceptSuggestions, network: network)) != nil {
            showToast("Accepted suggested rules for \(network)")
        }
    }

    func denyFirewallSuggestions(network: String) async {
        if await perform(ProviderRequest(action: .firewallDenySuggestions, network: network)) != nil {
            showToast("Dismissed suggested rules for \(network)")
        }
    }

    func setNetworkFirewallAutoAccept(network: String, enabled: Bool) async {
        _ = await perform(ProviderRequest(action: .setNetworkFirewallAutoAccept, enabled: enabled, network: network))
    }

    private func perform(_ request: ProviderRequest) async -> ProviderResponse? {
        guard !isLoading, !isQuitting else { return nil }
        isLoading = true
        defer { isLoading = false }
        do {
            let response = try await TunnelIPC.request(request)
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            error = nil
            return response
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }
}
