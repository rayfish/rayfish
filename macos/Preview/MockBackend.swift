import Foundation
import NetworkExtension

/// In-memory `TunnelBackend` for running the macOS UI without signing,
/// entitlements, or a Rust build, and for unit-testing `TunnelController`.
///
/// Every `ProviderRequest.Action` is matched exhaustively so protocol additions
/// keep the preview backend in sync. Slow actions (like `join`) pause briefly
/// by default so spinners and busy states are visible; pass `actionDelay: .zero`
/// in tests.
@MainActor
final class MockBackend: TunnelBackend {
    let supportsSystemServices = false
    let connectsOnStartup: Bool

    private let connectDelay: Duration
    private let slowActionDelay: Duration
    private var state: NEVPNStatus = .disconnected
    private var status: ProviderStatus
    private var firewall: ProviderFirewallState
    private var machines: [ProviderMachine]
    private var nextNetworkNumber = 1
    private var nextInviteNumber = 1

    init(
        connectsOnStartup: Bool = true,
        connectDelay: Duration = .milliseconds(250),
        slowActionDelay: Duration = .milliseconds(1100)
    ) {
        self.connectsOnStartup = connectsOnStartup
        self.connectDelay = connectDelay
        self.slowActionDelay = slowActionDelay
        self.status = Self.initialStatus()
        self.firewall = Self.initialFirewall()
        self.machines = Self.initialMachines()
    }

    func currentStatus() async throws -> NEVPNStatus {
        state
    }

    func connect(
        onActivity: @escaping @MainActor (String?) -> Void,
        onStatus: @escaping @MainActor (NEVPNStatus) -> Void,
        isQuitting: @escaping @MainActor () -> Bool
    ) async throws {
        onActivity("Connecting to preview mesh...")
        state = .connecting
        onStatus(.connecting)
        if connectDelay > .zero {
            try await Task.sleep(for: connectDelay)
        }
        guard !isQuitting() else { return }
        state = .connected
        status.active = true
        onStatus(.connected)
    }

    func disconnect(onStatus: @escaping @MainActor (NEVPNStatus) -> Void) async throws {
        state = .disconnecting
        onStatus(.disconnecting)
        state = .disconnected
        status.active = false
        onStatus(.disconnected)
    }

    func request(_ request: ProviderRequest) async throws -> ProviderResponse {
        guard state == .connected else { throw TunnelIPCError.unavailable }
        if Self.isSlow(request.action), slowActionDelay > .zero {
            try await Task.sleep(for: slowActionDelay)
        }
        advanceTransfers()

        var inviteCode: String?
        var message: String?

        switch request.action {
        case .status:
            break

        case .machines:
            return ProviderResponse(success: true, error: nil, status: nil, inviteCode: nil, machines: machines)

        case .create:
            let networkName = nonEmpty(request.name) ?? "mesh-\(nextNetworkNumber)"
            nextNetworkNumber += 1
            if status.networks.contains(where: { $0.name == networkName }) {
                throw TunnelIPCError.provider("Network \"\(networkName)\" already exists.")
            }
            let host = nonEmpty(request.hostname) ?? "macbook-preview"
            status.networks.append(ProviderNetwork(
                name: networkName,
                hostname: host,
                ipv6: status.ipv6,
                role: "coordinator",
                peers: []
            ))
            firewall.networks.append(ProviderNetworkFirewall(
                network: networkName,
                autoAccept: false,
                pendingRules: []
            ))

        case .join:
            let code = request.code?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !code.isEmpty else { throw TunnelIPCError.provider("An invite code is required.") }
            if code.lowercased().hasPrefix("fail") || code.lowercased() == "invalid" {
                throw TunnelIPCError.provider("Invalid invite code.")
            }
            let networkName = "joined-\(nextNetworkNumber)"
            nextNetworkNumber += 1
            let host = nonEmpty(request.hostname) ?? "macbook-preview"
            status.networks.append(ProviderNetwork(
                name: networkName,
                hostname: host,
                ipv6: status.ipv6,
                role: "member",
                peers: [
                    ProviderPeer(
                        hostname: "coordinator",
                        ipv6: "242:10::\(nextNetworkNumber)",
                        state: "direct",
                        latencyMs: 14,
                        isOwnDevice: false,
                        identity: "coord-\(nextNetworkNumber)-preview-id"
                    )
                ]
            ))
            firewall.networks.append(ProviderNetworkFirewall(
                network: networkName,
                autoAccept: false,
                pendingRules: []
            ))

        case .invite:
            let network = try required(request.name, "A network name is required.")
            let number = nextInviteNumber
            nextInviteNumber += 1
            inviteCode = "rayfish-preview-invite-\(network)-\(number)"

        case .leave:
            let network = try required(request.name, "A network name is required.")
            status.networks.removeAll { $0.name == network }
            status.pendingRequests.removeAll { $0.network == network }
            status.exitNodes.removeAll { $0.network == network }
            status.sshRules?.removeAll { $0.network == network }
            firewall.networks.removeAll { $0.network == network }

        case .setHostname:
            let network = try required(request.name, "A network name is required.")
            let hostname = try required(request.hostname, "A hostname is required.")
            if let index = status.networks.firstIndex(where: { $0.name == network }) {
                status.networks[index].hostname = hostname
            }

        case .acceptRequest:
            let network = try required(request.name, "A network name is required.")
            let id = try required(request.id, "A request ID is required.")
            if let index = status.pendingRequests.firstIndex(where: { $0.network == network && $0.id == id }) {
                let pending = status.pendingRequests.remove(at: index)
                if let netIndex = status.networks.firstIndex(where: { $0.name == network }) {
                    status.networks[netIndex].peers.append(ProviderPeer(
                        hostname: pending.hostname ?? pending.id,
                        ipv6: "242:20::\(status.networks[netIndex].peers.count + 2)",
                        state: "direct",
                        latencyMs: 19,
                        isOwnDevice: false,
                        identity: pending.id
                    ))
                }
            }

        case .denyRequest:
            let network = try required(request.name, "A network name is required.")
            let id = try required(request.id, "A request ID is required.")
            status.pendingRequests.removeAll { $0.network == network && $0.id == id }

        case .setSetting:
            guard let setting = request.setting, let enabled = request.enabled else {
                throw TunnelIPCError.provider("A setting and its value are required.")
            }
            switch setting {
            case .dns: status.dnsEnabled = enabled
            case .mdns:
                status.mdnsEnabled = enabled
                status.mdnsActive = enabled
            case .ssh: status.sshEnabled = enabled
            case .quicFqCodel: status.quicFqCodel = enabled
            }

        case .connectPeer:
            let peer = try required(request.id, "A peer identity is required.")
            if peer.lowercased().hasPrefix("fail") {
                throw TunnelIPCError.provider("Could not reach peer \(peer).")
            }
            message = "Connected to \(peer)"

        case .approveConnection:
            let id = try required(request.id, "A connection request ID is required.")
            status.connectionRequests.removeAll { $0.id == id }

        case .rejectConnection:
            let id = try required(request.id, "A connection request ID is required.")
            status.connectionRequests.removeAll { $0.id == id }

        case .blockConnection:
            let id = try required(request.id, "A connection request ID is required.")
            status.connectionRequests.removeAll { $0.id == id }
            addBlocked(id)

        case .acceptInvitation:
            let id = try required(request.id, "An invitation ID is required.")
            if let index = status.invitations?.firstIndex(where: { $0.id == id }) {
                let invitation = status.invitations!.remove(at: index)
                status.networks.append(ProviderNetwork(
                    name: invitation.network,
                    hostname: "macbook-preview",
                    ipv6: status.ipv6,
                    role: "member",
                    peers: [
                        ProviderPeer(
                            hostname: invitation.coordinator,
                            ipv6: "242:30::1",
                            state: "direct",
                            latencyMs: 22,
                            isOwnDevice: false,
                            identity: invitation.coordinator
                        )
                    ]
                ))
                firewall.networks.append(ProviderNetworkFirewall(
                    network: invitation.network,
                    autoAccept: false,
                    pendingRules: []
                ))
            }

        case .declineInvitation:
            let id = try required(request.id, "An invitation ID is required.")
            status.invitations?.removeAll { $0.id == id }

        case .sendInvite:
            let network = try required(request.name, "A network name is required.")
            let recipient = try required(request.peer, "A recipient identity is required.")
            message = "Invitation sent to \(recipient) for \(network)"

        case .setInboundPolicy:
            guard let policy = request.inboundPolicy else {
                throw TunnelIPCError.provider("An inbound policy is required.")
            }
            status.inboundPolicy = policy

        case .blockPeer:
            let peer = try required(request.peer, "A peer identity is required.")
            addBlocked(peer)

        case .unblockPeer:
            let peer = try required(request.peer, "A peer identity is required.")
            status.blocked?.removeAll { $0 == peer }

        case .acceptFile:
            guard let fileId = request.fileId, let directory = request.directory else {
                throw TunnelIPCError.provider("A file and destination are required.")
            }
            if let index = status.files?.firstIndex(where: { $0.transferId == fileId }) {
                let size = status.files![index].size
                let filename = status.files![index].filename
                status.files![index].state = .transferring
                status.files![index].transferred = max(1, (size + 2) / 3)
                status.files![index].destination = (directory as NSString).appendingPathComponent(filename)
            }

        case .rejectFile:
            guard let fileId = request.fileId else {
                throw TunnelIPCError.provider("A file ID is required.")
            }
            status.files?.removeAll { $0.transferId == fileId }

        case .setFileAutoAccept:
            let peer = try required(request.peer, "A peer is required.")
            let allow = request.enabled ?? false
            var peers = status.fileAutoAcceptPeers ?? []
            if allow {
                if !peers.contains(peer) { peers.append(peer) }
            } else {
                peers.removeAll { $0 == peer }
            }
            status.fileAutoAcceptPeers = peers

        case .setSSHRule:
            let network = try required(request.name, "A network name is required.")
            let peer = try required(request.id, "A peer is required.")
            let allow = request.enabled ?? false
            let users = request.users ?? []
            var rules = status.sshRules ?? []
            rules.removeAll { $0.network == network && $0.peer == peer }
            if allow {
                rules.append(ProviderSSHRule(network: network, peer: peer, users: users))
            }
            status.sshRules = rules

        case .firewallShow:
            break

        case .firewallAdd:
            guard let direction = request.direction, let action = request.ruleAction,
                  let protocolName = request.protocolName else {
                throw TunnelIPCError.provider("Direction, action, and protocol are required.")
            }
            firewall.rules.append(ProviderFirewallRule(
                direction: direction,
                action: action,
                protocolName: protocolName,
                port: nonEmpty(request.port) ?? "*",
                peer: nonEmpty(request.peer) ?? "any",
                network: nonEmpty(request.network) ?? "any"
            ))

        case .firewallRemove:
            guard let index = request.ruleIndex, Int(index) < firewall.rules.count else {
                throw TunnelIPCError.provider("Rule index out of range.")
            }
            firewall.rules.remove(at: Int(index))

        case .firewallSetDefault:
            firewall.defaultInbound = try required(request.ruleAction, "An action is required.")

        case .firewallSetOutboundDefault:
            firewall.defaultOutbound = try required(request.ruleAction, "An action is required.")

        case .firewallSetEnabled:
            firewall.disabled = !(request.enabled ?? true)

        case .firewallSetReject:
            firewall.reject = request.enabled ?? false

        case .firewallAcceptSuggestions:
            let network = try required(request.network ?? request.name, "A network name is required.")
            if let index = firewall.networks.firstIndex(where: { $0.network == network }) {
                firewall.rules.append(contentsOf: firewall.networks[index].pendingRules)
                firewall.networks[index].pendingRules = []
            }
            if let netIndex = status.networks.firstIndex(where: { $0.name == network }) {
                status.networks[netIndex].pendingSuggestions = 0
            }

        case .firewallDenySuggestions:
            let network = try required(request.network ?? request.name, "A network name is required.")
            if let index = firewall.networks.firstIndex(where: { $0.network == network }) {
                firewall.networks[index].pendingRules = []
            }
            if let netIndex = status.networks.firstIndex(where: { $0.name == network }) {
                status.networks[netIndex].pendingSuggestions = 0
            }

        case .setNetworkFirewallAutoAccept:
            let network = try required(request.network ?? request.name, "A network name is required.")
            let enabled = request.enabled ?? false
            if let index = firewall.networks.firstIndex(where: { $0.network == network }) {
                firewall.networks[index].autoAccept = enabled
            }
            if let netIndex = status.networks.firstIndex(where: { $0.name == network }) {
                status.networks[netIndex].autoAcceptFirewall = enabled
            }

        case .selectExitNode:
            let network = try required(request.network, "A network name is required.")
            if let index = status.exitNodes.firstIndex(where: { $0.network == network }) {
                status.exitNodes[index].using = request.peer
            }

        case .createNetworkGroup:
            let name = try required(request.name, "A group name is required.")
            if status.networkGroups.contains(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
                throw TunnelIPCError.provider("Group \"\(name)\" already exists.")
            }
            status.networkGroups.append(ProviderNetworkGroup(
                name: name,
                createdAt: UInt64(Date().timeIntervalSince1970)
            ))

        case .renameNetworkGroup:
            let name = try required(request.name, "A group name is required.")
            let newName = try required(request.newName, "A new group name is required.")
            guard let index = status.networkGroups.firstIndex(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) else {
                throw TunnelIPCError.provider("Group \"\(name)\" does not exist.")
            }
            if name.caseInsensitiveCompare(newName) != .orderedSame,
               status.networkGroups.contains(where: { $0.name.caseInsensitiveCompare(newName) == .orderedSame }) {
                throw TunnelIPCError.provider("Group \"\(newName)\" already exists.")
            }
            status.networkGroups[index].name = newName
            for netIndex in status.networks.indices {
                if status.networks[netIndex].group?.caseInsensitiveCompare(name) == .orderedSame {
                    status.networks[netIndex].group = newName
                }
            }

        case .deleteNetworkGroup:
            let name = try required(request.name, "A group name is required.")
            status.networkGroups.removeAll { $0.name.caseInsensitiveCompare(name) == .orderedSame }
            for netIndex in status.networks.indices {
                if status.networks[netIndex].group?.caseInsensitiveCompare(name) == .orderedSame {
                    status.networks[netIndex].group = nil
                }
            }

        case .setNetworkGroup:
            let network = try required(request.network ?? request.name, "A network name is required.")
            guard let netIndex = status.networks.firstIndex(where: { $0.name == network }) else {
                throw TunnelIPCError.provider("Network \"\(network)\" does not exist.")
            }
            if let group = nonEmpty(request.group) {
                if !status.networkGroups.contains(where: { $0.name.caseInsensitiveCompare(group) == .orderedSame }) {
                    status.networkGroups.append(ProviderNetworkGroup(
                        name: group,
                        createdAt: UInt64(Date().timeIntervalSince1970)
                    ))
                }
                let canonical = status.networkGroups.first { $0.name.caseInsensitiveCompare(group) == .orderedSame }?.name ?? group
                status.networks[netIndex].group = canonical
            } else {
                status.networks[netIndex].group = nil
            }
        }

        return ProviderResponse(
            success: true,
            error: nil,
            status: status,
            inviteCode: inviteCode,
            message: message,
            firewall: firewall
        )
    }

    private func advanceTransfers() {
        guard var files = status.files else { return }
        for index in files.indices where files[index].state == .transferring {
            let step = max(1, (files[index].size + 2) / 3)
            let next = files[index].transferred + step
            if next >= files[index].size {
                files[index].transferred = files[index].size
                files[index].state = .received
            } else {
                files[index].transferred = next
            }
        }
        status.files = files
    }

    private func addBlocked(_ peer: String) {
        var blocked = status.blocked ?? []
        if !blocked.contains(peer) { blocked.append(peer) }
        status.blocked = blocked
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else { return nil }
        return trimmed
    }

    private func required(_ value: String?, _ error: String) throws -> String {
        guard let value = nonEmpty(value) else { throw TunnelIPCError.provider(error) }
        return value
    }

    private static func isSlow(_ action: ProviderRequest.Action) -> Bool {
        switch action {
        case .join, .connectPeer, .approveConnection, .acceptInvitation: true
        default: false
        }
    }

    private static func initialStatus() -> ProviderStatus {
        ProviderStatus(
            v4BridgeEnabled: false,
            active: true,
            ipv6: "242:a1b2::1",
            networks: [
                ProviderNetwork(
                    name: "home-lab",
                    hostname: "macbook-preview",
                    ipv6: "242:a1b2::1",
                    role: "coordinator",
                    peers: [
                        ProviderPeer(
                            hostname: "nas-box",
                            ipv6: "242:a1b2::2",
                            state: "direct",
                            latencyMs: 4,
                            isOwnDevice: true,
                            identity: "nasbox7f3e2100aabbccdd"
                        ),
                        ProviderPeer(
                            hostname: "build-linux",
                            ipv6: "242:a1b2::3",
                            state: "relay",
                            latencyMs: 38,
                            isOwnDevice: false,
                            identity: "buildlnx98a41200ffee11"
                        ),
                        ProviderPeer(
                            hostname: "iphone",
                            ipv6: "242:a1b2::4",
                            state: "offline",
                            latencyMs: nil,
                            isOwnDevice: true,
                            identity: "iphone1122334455667788"
                        )
                    ],
                    pendingSuggestions: 0,
                    autoAcceptFirewall: false
                ),
                ProviderNetwork(
                    name: "studio",
                    hostname: "macbook-preview",
                    ipv6: "242:a1b2::1",
                    role: "member",
                    peers: [
                        ProviderPeer(
                            hostname: "render-node",
                            ipv6: "242:c3d4::2",
                            state: "direct",
                            latencyMs: 11,
                            isOwnDevice: false,
                            identity: "rendernode445566778899"
                        )
                    ],
                    pendingSuggestions: 1,
                    autoAcceptFirewall: false
                )
            ],
            pendingRequests: [
                ProviderJoinRequest(
                    network: "home-lab",
                    id: "req7a9c",
                    hostname: "guest-laptop",
                    waitingSecs: 18
                )
            ],
            identity: "preview7f3e2100aabbccddeeff00112233445566778899aabbccddeeff0011",
            connectionRequests: [
                ProviderConnectionRequest(
                    id: "conn42f",
                    hostname: "alex-thinkpad",
                    waitingSecs: 42
                )
            ],
            dnsEnabled: true,
            mdnsEnabled: true,
            mdnsActive: true,
            files: [
                ProviderFile(
                    transferId: 101,
                    peer: "nas-box",
                    filename: "release-notes.pdf",
                    size: 4_820_000,
                    state: .pending,
                    transferred: 0,
                    destination: nil
                ),
                ProviderFile(
                    transferId: 100,
                    peer: "render-node",
                    filename: "screenshot.png",
                    size: 1_240_000,
                    state: .received,
                    transferred: 1_240_000,
                    destination: "/tmp/screenshot.png"
                )
            ],
            sshEnabled: true,
            sshRules: [
                ProviderSSHRule(network: "home-lab", peer: "nas-box", users: ["admin"])
            ],
            fileAutoAcceptPeers: ["nas-box"],
            connectionWarning: nil,
            quicFqCodel: true,
            inboundPolicy: .known,
            blocked: [],
            invitations: [
                ProviderInvitation(
                    id: "inv-design-1",
                    network: "design-team",
                    coordinator: "sam-mac-studio"
                )
            ],
            exitNodes: [
                ProviderExitNodeNetwork(
                    network: "home-lab",
                    using: nil,
                    available: ["nas-box"],
                    refused: [],
                    problem: nil
                )
            ]
        )
    }

    private static func initialFirewall() -> ProviderFirewallState {
        ProviderFirewallState(
            defaultInbound: "deny",
            defaultOutbound: "allow",
            reject: false,
            disabled: false,
            rules: [
                ProviderFirewallRule(
                    direction: "in",
                    action: "allow",
                    protocolName: "tcp",
                    port: "22",
                    peer: "nas-box",
                    network: "home-lab"
                )
            ],
            networks: [
                ProviderNetworkFirewall(
                    network: "home-lab",
                    autoAccept: false,
                    pendingRules: []
                ),
                ProviderNetworkFirewall(
                    network: "studio",
                    autoAccept: false,
                    pendingRules: [
                        ProviderFirewallRule(
                            direction: "in",
                            action: "allow",
                            protocolName: "tcp",
                            port: "8080",
                            peer: "render-node",
                            network: "studio",
                            suggestedBy: "studio"
                        )
                    ]
                )
            ]
        )
    }

    private static func initialMachines() -> [ProviderMachine] {
        [
            ProviderMachine(
                identity: "nasbox7f3e2100aabbccdd",
                hostname: "nas-box",
                ipv6: "242:a1b2::2",
                state: "online",
                networks: ["home-lab"]
            ),
            ProviderMachine(
                identity: "buildlnx98a41200ffee11",
                hostname: "build-linux",
                ipv6: "242:a1b2::3",
                state: "online",
                networks: ["home-lab"]
            )
        ]
    }
}
