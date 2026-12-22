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

    private let backend: any TunnelBackend
    private let fileHandoff: FileHandoff
    private var deliveredFiles: [FileHandoff.Delivered]
    private var deliveryTask: Task<Void, Never>?
    /// The last status from the extension, before `FileHandoff.present`.
    private var providerStatus: ProviderStatus?

    var supportsSystemServices: Bool { backend.supportsSystemServices }

    /// What the UI shows. Kept separate from `status` because assigning a
    /// `@Published` property inside its own `didSet` recurses until the
    /// stack overflows.
    @Published private var presentedStatus: ProviderStatus?

    var status: ProviderStatus? {
        get { presentedStatus }
        set {
            providerStatus = newValue
            if backend.supportsSystemServices {
                presentedStatus = FileHandoff.present(newValue, delivered: deliveredFiles, incoming: fileHandoff.incoming)
                notifications.update(presentedStatus)
                deliverReceivedFiles()
            } else {
                presentedStatus = newValue
            }
        }
    }
    @Published private(set) var firewall: ProviderFirewallState?
    @Published private(set) var machines: [ProviderMachine] = []
    @Published private(set) var machinesError: String?
    @Published private(set) var isRefreshingMachines = false
    @Published var error: String? {
        didSet {
            errorSince = error == nil ? nil : Date()
            if let error, error != oldValue { RayfishLog.app.error("\(error, privacy: .public)") }
        }
    }
    private var errorSince: Date?
    /// How long the failure of a command stays on screen.
    private static let errorLifetime: TimeInterval = 30
    /// What the status poll reports. Kept apart from `error` so that a poll
    /// does not erase the failure of a command at once.
    @Published private(set) var pollError: String? {
        didSet {
            if let pollError, pollError != oldValue { RayfishLog.app.error("\(pollError, privacy: .public)") }
        }
    }
    var visibleError: String? { error ?? pollError }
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

    init(backend: (any TunnelBackend)? = nil,
         fileHandoff: FileHandoff = FileHandoff()) {
        let resolved = backend ?? ExtensionBackend()
        self.backend = resolved
        self.fileHandoff = fileHandoff
        deliveredFiles = resolved.supportsSystemServices ? fileHandoff.savedDelivered() : []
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
        if backend.supportsSystemServices {
            startNetworkMonitoring()
            Task { await notifications.requestAuthorization() }
        }
        refreshLaunchAtLogin()
        RayfishLog.app.info("Starting Rayfish build \(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown", privacy: .public)")
        do {
            let current = try await backend.currentStatus()
            RayfishLog.startup("initial preferences loaded", since: started, logger: RayfishLog.app)
            let needsImport = backend.supportsSystemServices
                && LegacyDaemon.isInstalled
                && !UserDefaults.standard.bool(forKey: Self.migrationCompletedKey)
            let reconnectAfterUpdate = backend.supportsSystemServices
                && UserDefaults.standard.bool(forKey: Self.reconnectAfterUpdateKey)
            if backend.supportsSystemServices {
                UserDefaults.standard.removeObject(forKey: Self.reconnectAfterUpdateKey)
            }
            wantsConnection = backend.connectsOnStartup
                || reconnectAfterUpdate || needsImport || launchAtLoginEnabled
                || current == .connected
                || current == .connecting
                || current == .reasserting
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
                let current = (try? await self.backend.currentStatus()) ?? .disconnected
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

    func dismissError() {
        error = nil
        pollError = nil
    }

    func refresh() async {
        guard !isLoading, !isRefreshing, !isQuitting else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        do {
            let current = try await backend.currentStatus()
            guard !isLoading, !isQuitting else { return }
            connectionStatus = current
            guard isConnected else { status = nil; firewall = nil; pollError = nil; clearMachines(); return }
            let response = try await backend.request(ProviderRequest(action: .status))
            guard !isLoading, !isQuitting else { return }
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            if backend.supportsSystemServices, status?.needsTCPHelper == true { try SSHHelper.register() }
            pollError = (backend.supportsSystemServices && status?.needsTCPHelper == true) ? SSHHelper.approvalMessage : nil
            if let errorSince, Date().timeIntervalSince(errorSince) >= Self.errorLifetime { error = nil }
            if Date().timeIntervalSince(lastMachinesRefresh) >= 30 { refreshMachines() }
        } catch {
            if !isLoading, !isQuitting { pollError = error.localizedDescription }
        }
    }

    func connect() async {
        wantsConnection = true
        guard !isLoading, !isQuitting else { return }
        let started = DispatchTime.now().uptimeNanoseconds
        RayfishLog.app.info("Starting VPN connection attempt")
        isLoading = true
        dismissError()
        clearMachines()
        defer { isLoading = false; activity = nil }
        do {
            try await backend.connect(
                onActivity: { [weak self] in self?.activity = $0 },
                onStatus: { [weak self] in self?.connectionStatus = $0 },
                isQuitting: { [weak self] in self?.isQuitting ?? true }
            )
            guard !isQuitting else { return }
            RayfishLog.startup("VPN connected", since: started, logger: RayfishLog.app)
            let response = try await backend.request(ProviderRequest(action: .status))
            RayfishLog.startup("initial status received", since: started, logger: RayfishLog.app)
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            if backend.supportsSystemServices, status?.needsTCPHelper == true {
                try SSHHelper.register(openSettings: true)
                pollError = SSHHelper.approvalMessage
            }
            refreshMachines()
            if backend.supportsSystemServices {
                UserDefaults.standard.set(true, forKey: Self.migrationCompletedKey)
            }
            RayfishLog.startup("connection ready", since: started, logger: RayfishLog.app)
        } catch {
            guard !isQuitting else { return }
            RayfishLog.startup("connection attempt failed", since: started, logger: RayfishLog.app)
            self.error = error.localizedDescription
            connectionStatus = (try? await backend.currentStatus()) ?? .disconnected
            if connectionStatus == .disconnected || connectionStatus == .invalid {
                status = nil
                firewall = nil
            }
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
            dismissError()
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
            if forUpdate, backend.supportsSystemServices {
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
        try await backend.disconnect(onStatus: { [weak self] in self?.connectionStatus = $0 })
        if connectionStatus == .disconnected || connectionStatus == .invalid {
            status = nil
            firewall = nil
        }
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
        return await perform(ProviderRequest(action: .renameNetworkGroup, name: name, newName: trimmed),
                             toast: "Renamed group to \"\(trimmed)\"") != nil
    }

    func deleteNetworkGroup(name: String) async {
        _ = await perform(ProviderRequest(action: .deleteNetworkGroup, name: name), toast: "Deleted group \"\(name)\"")
    }

    func setNetworkGroup(network: String, group: String?) async {
        let trimmed = group?.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = (trimmed?.isEmpty == false) ? trimmed : nil
        let toast = target.map { "Moved \(network) to \($0)" } ?? "Removed \(network) from group"
        _ = await perform(ProviderRequest(action: .setNetworkGroup, group: target, network: network), toast: toast)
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

    func makeCoordinator(network: String, peer: String, label: String) async {
        _ = await perform(
            ProviderRequest(action: .adminAdd, peer: peer, network: network),
            toast: "Made \(label) a coordinator of \(network)"
        )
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
                guard let backend = self?.backend else { return }
                let response = try await backend.request(ProviderRequest(action: .machines))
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
        if backend.supportsSystemServices, setting == .ssh, enabled {
            do { try SSHHelper.register(openSettings: true) }
            catch { self.error = error.localizedDescription; return }
        }
        guard await perform(ProviderRequest(action: .setSetting, setting: setting, enabled: enabled)) != nil else { return }
        if backend.supportsSystemServices, setting == .ssh, enabled { pollError = SSHHelper.approvalMessage }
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
        guard backend.supportsSystemServices else {
            launchAtLoginEnabled = enabled
            error = nil
            return
        }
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
        guard backend.supportsSystemServices else { return }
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
        let destination = backend.supportsSystemServices
            ? await fileHandoff.stagingDirectory(for: directory, replace: replace)
            : directory
        do {
            // Returns once the receive starts; status polling shows its progress.
            let response = try await backend.request(ProviderRequest(action: .acceptFile, fileId: file.transferId,
                                                                     directory: destination.path, uid: getuid(), gid: getgid()))
            guard isConnected, !isQuitting else { return }
            status = response.status
        } catch TunnelIPCError.provider(let message) {
            if backend.supportsSystemServices { await fileHandoff.forget(destination) }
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
        await perform(ProviderRequest(action: .firewallAdd, direction: direction, ruleAction: action,
                                      protocolName: protocolName, port: port.isEmpty ? nil : port,
                                      peer: peer, network: network), toast: "Firewall rule added") != nil
    }

    func removeFirewallRule(_ rule: ProviderFirewallRule, at index: UInt32) async {
        // The list can change while the question is on screen, and the core
        // removes by position.
        guard await perform(ProviderRequest(action: .firewallShow)) != nil else { return }
        guard let rules = firewall?.rules, rules.indices.contains(Int(index)), rules[Int(index)] == rule else {
            error = "The firewall rules changed, so nothing was removed."
            return
        }
        _ = await perform(ProviderRequest(action: .firewallRemove, ruleIndex: index), toast: "Firewall rule removed")
    }

    func setFirewallDefaultInbound(_ action: String) async {
        _ = await perform(ProviderRequest(action: .firewallSetDefault, ruleAction: action), toast: "Inbound default set to \(action)")
    }

    func setFirewallDefaultOutbound(_ action: String) async {
        _ = await perform(ProviderRequest(action: .firewallSetOutboundDefault, ruleAction: action), toast: "Outbound default set to \(action)")
    }

    func setFirewallEnabled(_ enabled: Bool) async {
        _ = await perform(ProviderRequest(action: .firewallSetEnabled, enabled: enabled), toast: enabled ? "Firewall resumed" : "Firewall paused")
    }

    func setFirewallReject(_ reject: Bool) async {
        _ = await perform(ProviderRequest(action: .firewallSetReject, enabled: reject))
    }

    func acceptFirewallSuggestions(network: String) async {
        _ = await perform(ProviderRequest(action: .firewallAcceptSuggestions, network: network), toast: "Accepted suggested rules for \(network)")
    }

    func denyFirewallSuggestions(network: String) async {
        _ = await perform(ProviderRequest(action: .firewallDenySuggestions, network: network), toast: "Dismissed suggested rules for \(network)")
    }

    func setNetworkFirewallAutoAccept(network: String, enabled: Bool) async {
        _ = await perform(ProviderRequest(action: .setNetworkFirewallAutoAccept, enabled: enabled, network: network))
    }

    private func perform(_ request: ProviderRequest, toast: String? = nil) async -> ProviderResponse? {
        guard !isLoading, !isQuitting else { return nil }
        isLoading = true
        defer { isLoading = false }
        do {
            let response = try await backend.request(request)
            status = response.status
            if let firewall = response.firewall { self.firewall = firewall }
            error = nil
            if let toast { showToast(toast) }
            return response
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }
}
