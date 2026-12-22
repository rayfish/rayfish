import Foundation
import NetworkExtension
import OSLog

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var node: Node?
    private var appliedDNS: Bool?
    private var appliedExit = false
    /// Set by `stopTunnel`, which can run before the start callback has a node
    /// to hand over. The lock makes the check and the hand-over one step.
    private let stopLock = NSLock()
    private var stopRequested = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let started = DispatchTime.now().uptimeNanoseconds
        RayfishLog.tunnel.info("Starting tunnel build \(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown", privacy: .public)")
        var startingNode: Node?
        stopLock.withLock { stopRequested = false }
        do {
            let directory = try stateDirectory()
            let node = Node(configDir: directory.path)
            startingNode = node
            RayfishLog.startup("node created", since: started, logger: RayfishLog.tunnel)
            if let legacy = try LegacyDaemon.discover() {
                RayfishLog.tunnel.info("Checking legacy daemon migration")
                try legacy.migrateIfNeeded(to: directory) { source in
                    try node.migrateLegacyState(source: source.path)
                }
            }
            RayfishLog.startup("legacy migration checked", since: started, logger: RayfishLog.tunnel)
            guard let owner = TunnelOwner.uid(in: (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration) else {
                throw ProviderError.missingOwner
            }
            try node.start(ownerUid: owner)
            RayfishLog.startup("Rust node started", since: started, logger: RayfishLog.tunnel)
            try node.prepareExitNode()
            let status = try node.status()
            RayfishLog.startup("node status read", since: started, logger: RayfishLog.tunnel)
            let exitSelected = status.exitNodes.contains { $0.using != nil }
            let settings = networkSettings(address: status.mesh.ipv6, dnsEnabled: status.services.dnsEnabled,
                                           exitSelected: exitSelected)
            RayfishLog.startup("applying network settings", since: started, logger: RayfishLog.tunnel)
            setTunnelNetworkSettings(settings) { [weak self] error in
                RayfishLog.startup("network settings callback received", since: started, logger: RayfishLog.tunnel)
                if let error {
                    RayfishLog.startup("network settings failed", since: started, logger: RayfishLog.tunnel)
                    node.stop()
                    RayfishLog.tunnel.error("Network settings failed: \(error.localizedDescription, privacy: .public)")
                    completionHandler(error)
                    return
                }
                guard let self else {
                    node.stop()
                    completionHandler(ProviderError.providerReleased)
                    return
                }
                do {
                    if self.stopLock.withLock({ self.stopRequested }) {
                        throw ProviderError.stoppedDuringStart
                    }
                    try node.activate()
                    RayfishLog.startup("packet forwarding activated", since: started, logger: RayfishLog.tunnel)
                    try self.stopLock.withLock {
                        if self.stopRequested { throw ProviderError.stoppedDuringStart }
                        self.node = node
                        self.appliedDNS = status.services.dnsEnabled
                        self.appliedExit = exitSelected
                    }
                    RayfishLog.tunnel.info("Tunnel is ready")
                    completionHandler(nil)
                } catch {
                    RayfishLog.startup("tunnel activation failed", since: started, logger: RayfishLog.tunnel)
                    node.stop()
                    RayfishLog.tunnel.error("Tunnel activation failed: \(error.localizedDescription, privacy: .public)")
                    completionHandler(error)
                }
            }
        } catch {
            RayfishLog.startup("tunnel startup failed", since: started, logger: RayfishLog.tunnel)
            startingNode?.stop()
            RayfishLog.tunnel.error("Tunnel startup failed: \(error.localizedDescription, privacy: .public)")
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let started = DispatchTime.now().uptimeNanoseconds
        RayfishLog.tunnel.info("Stopping tunnel, reason \(reason.rawValue)")
        let stoppingNode = stopLock.withLock {
            stopRequested = true
            let current = node
            node = nil
            appliedDNS = nil
            appliedExit = false
            return current
        }
        stoppingNode?.stop()
        let elapsedMs = (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000
        RayfishLog.tunnel.info("Tunnel stopped in \(elapsedMs) ms")
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        Task { @MainActor [weak self] in
            guard let self else { completionHandler?(nil); return }
            await self.handleMessage(messageData, completionHandler: completionHandler)
        }
    }

    @MainActor
    private func handleMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) async {
        do {
            let request = try JSONDecoder().decode(ProviderRequest.self, from: messageData)
            RayfishLog.tunnel.debug("Handling \(request.action.rawValue, privacy: .public)")
            guard let node else { throw ProviderError.notStarted }
            let previousDNS = appliedDNS
            let previousExit = appliedExit
            let selecting = request.action == .selectExitNode
            let previousSelection = selecting ? try node.status().exitNodes.first { $0.using != nil } : nil
            let stagedExit = selecting && request.peer != nil && !appliedExit
            // Drop the capture routes before the core unpins and rebinds the
            // underlay, so its new sockets never route back into the tunnel.
            let releasedExit = selecting && request.peer == nil && appliedExit
                && previousSelection?.network == request.network
            if releasedExit {
                try await applyExitRoutes(false, node: node)
            }
            if stagedExit {
                try node.prepareExitTransport()
                do {
                    try await applyExitRoutes(true, node: node)
                } catch {
                    try? node.prepareExitNode()
                    throw error
                }
            }
            let response: ProviderResponse
            do {
                response = try await Task.detached { try self.handle(request, node: node) }.value
            } catch {
                if stagedExit, let network = request.network,
                   (try? node.selectExitNode(network: network, peer: nil)) != nil {
                    try await applyExitRoutes(false, node: node)
                }
                if releasedExit {
                    try await applyExitRoutes(true, node: node)
                }
                throw error
            }
            guard self.node === node else { throw ProviderError.notStarted }
            if let status = response.status,
               appliedDNS != status.dnsEnabled || appliedExit != status.exitSelected {
                do {
                    try await setTunnelNetworkSettings(networkSettings(address: status.ipv6, dnsEnabled: status.dnsEnabled,
                        exitSelected: status.exitSelected))
                    appliedDNS = status.dnsEnabled
                    appliedExit = status.exitSelected
                } catch {
                    if request.action == .setSetting, request.setting == .dns, let previousDNS {
                        try node.setSetting(key: .dns, enabled: previousDNS)
                    }
                    if request.action == .selectExitNode, let network = request.network {
                        let prior = previousSelection?.network == network ? previousSelection?.using : nil
                        try? node.selectExitNode(network: network, peer: prior)
                    }
                    appliedExit = previousExit
                    throw error
                }
            }
            completionHandler?(try JSONEncoder().encode(response))
        } catch {
            // UniFFI's LocalizedError reflects the Swift enum, including its
            // module and escaped payload. Send the core's message to the app.
            let message: String
            if let appleError = error as? AppleError, case let .Network(reason) = appleError {
                message = reason
            } else {
                message = error.localizedDescription
            }
            RayfishLog.tunnel.error("Command failed: \(message, privacy: .private)")
            let response = ProviderResponse(success: false, error: message, status: nil, inviteCode: nil)
            completionHandler?(try? JSONEncoder().encode(response))
        }
    }

    /// Apply the tunnel settings with or without the exit capture routes.
    @MainActor
    private func applyExitRoutes(_ exitSelected: Bool, node: Node) async throws {
        let status = try node.status()
        try await setTunnelNetworkSettings(networkSettings(address: status.mesh.ipv6,
            dnsEnabled: status.services.dnsEnabled, exitSelected: exitSelected))
        appliedExit = exitSelected
    }

    private func networkSettings(address: String, dnsEnabled: Bool, exitSelected: Bool) -> NEPacketTunnelNetworkSettings {
        // Rayfish has no single tunnel server; macOS still requires a numeric IP here.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv6 = NEIPv6Settings(addresses: [address], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route(destinationAddress: "200::", networkPrefixLength: 7)]
        if exitSelected {
            ipv6.includedRoutes?.append(NEIPv6Route(destinationAddress: "::", networkPrefixLength: 0))
        }
        settings.ipv6Settings = ipv6
        if exitSelected {
            // ipv4::LOCAL_CLIENT_ADDR. The Rust core swaps it for the wire address.
            let ipv4 = NEIPv4Settings(addresses: ["10.64.0.2"], subnetMasks: ["255.255.255.255"])
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")]
            settings.ipv4Settings = ipv4
        }
        if dnsEnabled {
            let dns = NEDNSSettings(servers: ["200::53"])
            dns.matchDomains = exitSelected ? [""] : ["ray"]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }

    private func stateDirectory() throws -> URL {
        let manager = FileManager.default
        guard let root = manager.containerURL(forSecurityApplicationGroupIdentifier: "group.com.rayfish.app") else {
            throw ProviderError.missingAppGroup
        }
        let path = root.appendingPathComponent("rayfish", isDirectory: true)
        try manager.createDirectory(at: path, withIntermediateDirectories: true)
        return path
    }

    private func handle(_ request: ProviderRequest, node: Node) throws -> ProviderResponse {
        var inviteCode: String?
        var message: String?
        var firewall: ProviderFirewallState?
        switch request.action {
        case .status:
            break
        case .selectExitNode:
            guard let network = request.network else { throw ProviderError.missingNetworkName }
            try node.selectExitNode(network: network, peer: request.peer)
        case .machines:
            let machines = try node.machines().map { machine in
                ProviderMachine(identity: machine.identity, hostname: machine.hostname,
                                ipv6: machine.ipv6, state: machine.state, networks: machine.networks)
            }
            return ProviderResponse(success: true, error: nil, status: nil, inviteCode: nil, machines: machines)
        case .setSetting:
            guard let setting = request.setting, let enabled = request.enabled else {
                throw ProviderError.missingSetting
            }
            let key: GlobalSetting
            switch setting {
            case .dns: key = .dns
            case .mdns: key = .mdns
            case .ssh: key = .ssh
            case .quicFqCodel: key = .quicFqCodel
            }
            try node.setSetting(key: key, enabled: enabled)
        case .setFileAutoAccept:
            guard let peer = request.peer, !peer.isEmpty, let allow = request.enabled else {
                throw ProviderError.missingSetting
            }
            guard let owner = TunnelOwner.uid(in: (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration) else {
                throw ProviderError.missingOwner
            }
            try node.setFileAutoAccept(peer: peer, allow: allow, ownerUid: owner)
        case .setSSHRule:
            guard let network = request.name, let peer = request.id,
                  let users = request.users, let allow = request.enabled else { throw ProviderError.missingSetting }
            try node.setSshRule(network: network, peer: peer, users: users, allow: allow)
        case .firewallShow:
            firewall = try providerFirewall(node.firewallShow())
        case .firewallAdd:
            guard let direction = request.direction, let action = request.ruleAction,
                  let protocolName = request.protocolName else { throw ProviderError.missingSetting }
            try node.firewallAdd(direction: direction, action: action, protocol: protocolName,
                                 port: request.port, peer: request.peer, network: request.network)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallRemove:
            guard let index = request.ruleIndex else { throw ProviderError.missingSetting }
            try node.firewallRemove(index: index)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallSetDefault:
            guard let action = request.ruleAction else { throw ProviderError.missingSetting }
            try node.firewallSetDefaultInbound(action: action)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallSetOutboundDefault:
            guard let action = request.ruleAction else { throw ProviderError.missingSetting }
            try node.firewallSetDefaultOutbound(action: action)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallSetEnabled:
            guard let enabled = request.enabled else { throw ProviderError.missingSetting }
            try node.firewallSetEnabled(enabled: enabled)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallSetReject:
            guard let reject = request.enabled else { throw ProviderError.missingSetting }
            try node.firewallSetReject(reject: reject)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallAcceptSuggestions:
            guard let network = request.network ?? request.name, !network.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.firewallAcceptSuggestions(network: network)
            firewall = try providerFirewall(node.firewallShow())
        case .firewallDenySuggestions:
            guard let network = request.network ?? request.name, !network.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.firewallDenySuggestions(network: network)
            firewall = try providerFirewall(node.firewallShow())
        case .setNetworkFirewallAutoAccept:
            guard let network = request.network ?? request.name, !network.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            guard let enabled = request.enabled else { throw ProviderError.missingSetting }
            try node.setNetworkFirewallAutoAccept(network: network, enabled: enabled)
            firewall = try providerFirewall(node.firewallShow())
        case .connectPeer:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingPeer }
            message = try node.connectPeer(peer: id, hostname: request.hostname)
        case .approveConnection:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingPeer }
            try node.approveConnection(id: id)
        case .rejectConnection:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingPeer }
            try node.rejectConnection(id: id)
        case .blockConnection:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingPeer }
            try node.blockConnection(id: id)
        case .acceptInvitation:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingInvitation }
            try node.acceptInvitation(id: id)
        case .declineInvitation:
            guard let id = request.id, !id.isEmpty else { throw ProviderError.missingInvitation }
            try node.declineInvitation(id: id)
        case .sendInvite:
            guard let name = request.name, !name.isEmpty else { throw ProviderError.missingNetworkName }
            guard let peer = request.peer, !peer.isEmpty else { throw ProviderError.missingPeer }
            message = try node.sendInvite(network: name, recipient: peer)
        case .setInboundPolicy:
            guard let policy = request.inboundPolicy else { throw ProviderError.missingSetting }
            switch policy {
            case .anyone: try node.setInboundPolicy(policy: .anyone)
            case .known: try node.setInboundPolicy(policy: .known)
            case .nobody: try node.setInboundPolicy(policy: .nobody)
            }
        case .blockPeer:
            guard let peer = request.peer, !peer.isEmpty else { throw ProviderError.missingPeer }
            try node.blockPeer(peer: peer)
        case .unblockPeer:
            guard let peer = request.peer, !peer.isEmpty else { throw ProviderError.missingPeer }
            try node.unblockPeer(peer: peer)
        case .acceptFile:
            guard let id = request.fileId, let directory = request.directory, !directory.isEmpty,
                  let uid = request.uid, let gid = request.gid,
                  uid == TunnelOwner.uid(in: (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
            else { throw ProviderError.missingFile }
            try node.acceptFile(id: id, directory: directory, uid: uid, gid: gid)
        case .rejectFile:
            guard let id = request.fileId else { throw ProviderError.missingFile }
            try node.rejectFile(id: id)
        case .create:
            try node.createNetwork(name: request.name, hostname: request.hostname)
        case .join:
            guard let code = request.code, !code.isEmpty else {
                throw ProviderError.missingInviteCode
            }
            try node.joinNetwork(code: code, hostname: request.hostname)
        case .invite:
            guard let name = request.name, !name.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            inviteCode = try node.createInvite(network: name)
        case .leave:
            guard let name = request.name, !name.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.leaveNetwork(network: name)
        case .setHostname:
            guard let name = request.name, !name.isEmpty, let hostname = request.hostname, !hostname.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.setHostname(network: name, hostname: hostname)
        case .acceptRequest:
            guard let name = request.name, let id = request.id else {
                throw ProviderError.missingNetworkName
            }
            try node.acceptRequest(network: name, id: id)
        case .denyRequest:
            guard let name = request.name, let id = request.id else {
                throw ProviderError.missingNetworkName
            }
            try node.denyRequest(network: name, id: id)
        case .createNetworkGroup:
            guard let name = request.name, !name.isEmpty else {
                throw ProviderError.missingSetting
            }
            try node.createNetworkGroup(name: name)
        case .renameNetworkGroup:
            guard let name = request.name, !name.isEmpty, let newName = request.newName, !newName.isEmpty else {
                throw ProviderError.missingSetting
            }
            try node.renameNetworkGroup(name: name, newName: newName)
        case .deleteNetworkGroup:
            guard let name = request.name, !name.isEmpty else {
                throw ProviderError.missingSetting
            }
            try node.deleteNetworkGroup(name: name)
        case .setNetworkGroup:
            guard let network = request.network ?? request.name, !network.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.setNetworkGroup(network: network, group: request.group)
        case .adminAdd:
            guard let network = request.network, !network.isEmpty, let peer = request.peer, !peer.isEmpty else {
                throw ProviderError.missingNetworkName
            }
            try node.adminAdd(network: network, peer: peer)
        }
        if firewall == nil {
            firewall = try? providerFirewall(node.firewallShow())
        }
        return ProviderResponse(success: true, error: nil, status: status(from: try node.status()), inviteCode: inviteCode, message: message, firewall: firewall)
    }

    private func providerFirewall(_ state: FirewallState) throws -> ProviderFirewallState {
        ProviderFirewallState(
            defaultInbound: state.defaultInbound,
            defaultOutbound: state.defaultOutbound,
            reject: state.reject,
            disabled: state.disabled,
            rules: state.rules.map(providerFirewallRule),
            networks: state.networks.map { item in
                ProviderNetworkFirewall(
                    network: item.network,
                    autoAccept: item.autoAccept,
                    pendingRules: item.pendingRules.map(providerFirewallRule)
                )
            }
        )
    }

    private func providerFirewallRule(_ rule: FirewallRule) -> ProviderFirewallRule {
        ProviderFirewallRule(
            direction: rule.direction,
            action: rule.action,
            protocolName: rule.`protocol`,
            port: rule.port,
            peer: rule.peer,
            network: rule.network,
            suggestedBy: rule.suggestedBy
        )
    }

    private func status(from status: NodeStatus) -> ProviderStatus {
        ProviderStatus(
            v4BridgeEnabled: status.services.v4BridgeEnabled,
            active: status.mesh.active,
            ipv6: status.mesh.ipv6,
            networks: status.mesh.networks.map { network in
                ProviderNetwork(
                    name: network.name,
                    hostname: network.hostname,
                    ipv6: network.ipv6,
                    role: network.role,
                    peers: network.peers.map { peer in
                        ProviderPeer(
                            hostname: peer.hostname,
                            ipv6: peer.ipv6,
                            state: peer.state,
                            latencyMs: peer.latencyMs,
                            isOwnDevice: peer.isOwnDevice,
                            identity: peer.identity,
                            connectionIssue: peer.connectionIssue
                        )
                    },
                    pendingSuggestions: Int(network.pendingSuggestions),
                    autoAcceptFirewall: network.autoAcceptFirewall,
                    group: network.group
                )
            },
            pendingRequests: status.requests.pendingRequests.map { request in
                ProviderJoinRequest(
                    network: request.network,
                    id: request.id,
                    hostname: request.hostname,
                    waitingSecs: request.waitingSecs
                )
            },
            identity: status.requests.identity,
            connectionRequests: status.requests.connectionRequests.map { request in
                ProviderConnectionRequest(id: request.id, hostname: request.hostname, waitingSecs: request.waitingSecs)
            },
            dnsEnabled: status.services.dnsEnabled,
            mdnsEnabled: status.services.mdnsEnabled,
            mdnsActive: status.services.mdnsActive,
            files: status.files.map { file in
                ProviderFile(transferId: file.id, peer: file.peer, filename: file.filename,
                             size: file.size, state: file.state == .pending ? .pending
                                 : (file.state == .transferring ? .transferring : .received),
                             transferred: file.transferred,
                             destination: file.destination)
            },
            sshEnabled: status.ssh.enabled,
            sshRules: status.ssh.rules.map { ProviderSSHRule(network: $0.network, peer: $0.peer, users: $0.users) },
            fileAutoAcceptPeers: status.fileAutoAcceptPeers,
            quicFqCodel: status.services.quicFqCodel,
            inboundPolicy: providerPolicy(status.inbound.policy),
            blocked: status.inbound.blocked,
            invitations: status.inbound.invitations.filter { $0.state == .pending }.map { invitation in
                ProviderInvitation(id: invitation.id, network: invitation.network, coordinator: invitation.coordinator)
            },
            exitNodes: status.exitNodes.map { ProviderExitNodeNetwork(network: $0.network, using: $0.using,
                available: $0.available, refused: $0.refused, problem: $0.problem) },
            networkGroups: status.mesh.networkGroups.map { ProviderNetworkGroup(name: $0.name, createdAt: $0.createdAt) }
        )
    }

    private func providerPolicy(_ policy: InboundPolicy) -> ProviderInboundPolicy {
        switch policy {
        case .anyone: .anyone
        case .known: .known
        case .nobody: .nobody
        }
    }
}

private enum ProviderError: LocalizedError {
    case providerReleased
    case stoppedDuringStart
    case notStarted
    case missingInviteCode
    case missingNetworkName
    case missingAppGroup
    case missingSetting
    case missingPeer
    case missingOwner
    case missingFile
    case missingInvitation

    var errorDescription: String? {
        switch self {
        case .providerReleased:
            "Rayfish packet tunnel provider was released during startup"
        case .stoppedDuringStart:
            "Rayfish was turned off while it was starting"
        case .notStarted:
            "Rayfish is not connected"
        case .missingInviteCode:
            "An invite code is required"
        case .missingNetworkName:
            "A network name is required"
        case .missingAppGroup:
            "Rayfish shared storage is unavailable"
        case .missingSetting:
            "A setting and its value are required"
        case .missingPeer:
            "A peer identity or request ID is required"
        case .missingOwner:
            "Open the Rayfish app and reconnect to authorize your shell commands"
        case .missingFile:
            "A file and destination owned by the Rayfish user are required"
        case .missingInvitation:
            "An invitation ID is required"
        }
    }
}
