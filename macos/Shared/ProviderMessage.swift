import Foundation

struct ProviderRequest: Codable {
    enum Action: String, Codable {
        case status
        case create
        case join
        case invite
        case leave
        case setHostname
        case acceptRequest
        case denyRequest
        case machines
        case setSetting
        case connectPeer
        case approveConnection
        case rejectConnection
        case blockConnection
        case acceptInvitation
        case declineInvitation
        case sendInvite
        case setInboundPolicy
        case blockPeer
        case unblockPeer
        case acceptFile
        case rejectFile
        case setFileAutoAccept
        case setSSHRule
        case firewallShow
        case firewallAdd
        case firewallRemove
        case firewallSetDefault
        case firewallSetOutboundDefault
        case firewallSetEnabled
        case firewallSetReject
        case firewallAcceptSuggestions
        case firewallDenySuggestions
        case setNetworkFirewallAutoAccept
        case selectExitNode
        case createNetworkGroup
        case renameNetworkGroup
        case deleteNetworkGroup
        case setNetworkGroup
        case adminAdd
    }

    var action: Action
    var name: String? = nil
    var newName: String? = nil
    var group: String? = nil
    var code: String? = nil
    var hostname: String? = nil
    var id: String? = nil
    var setting: ProviderSetting? = nil
    var enabled: Bool? = nil
    var fileId: UInt64? = nil
    var ruleIndex: UInt32? = nil
    var directory: String? = nil
    var uid: UInt32? = nil
    var gid: UInt32? = nil
    var users: [String]? = nil
    var direction: String? = nil
    var ruleAction: String? = nil
    var protocolName: String? = nil
    var port: String? = nil
    var peer: String? = nil
    var network: String? = nil
    var inboundPolicy: ProviderInboundPolicy? = nil
}

enum ProviderInboundPolicy: String, Codable, CaseIterable {
    case anyone, known, nobody
}

enum ProviderSetting: String, Codable {
    case dns, mdns, ssh, quicFqCodel
}

struct ProviderResponse: Codable {
    var success: Bool
    var error: String?
    var status: ProviderStatus?
    var inviteCode: String?
    var machines: [ProviderMachine]? = nil
    var message: String? = nil
    var firewall: ProviderFirewallState? = nil
}

struct ProviderFirewallState: Codable, Equatable {
    var defaultInbound: String
    var defaultOutbound: String
    var reject: Bool = false
    var disabled: Bool
    var rules: [ProviderFirewallRule]
    var networks: [ProviderNetworkFirewall] = []
}

struct ProviderNetworkFirewall: Codable, Equatable, Identifiable {
    var network: String
    var autoAccept: Bool
    var pendingRules: [ProviderFirewallRule]

    var id: String { network }
}

struct ProviderFirewallRule: Codable, Equatable, Identifiable {
    var direction: String
    var action: String
    var protocolName: String
    var port: String
    var peer: String
    var network: String
    var suggestedBy: String? = nil

    var id: String { "\(direction):\(action):\(protocolName):\(port):\(peer):\(network):\(suggestedBy ?? "")" }
}

struct ProviderStatus: Codable, Equatable {
    var v4BridgeEnabled: Bool? = nil
    var needsTCPHelper: Bool { sshEnabled == true || v4BridgeEnabled != false }
    var active: Bool
    var ipv6: String
    var networks: [ProviderNetwork]
    var pendingRequests: [ProviderJoinRequest]
    var identity: String? = nil
    var connectionRequests: [ProviderConnectionRequest] = []
    var dnsEnabled: Bool = true
    var mdnsEnabled: Bool = true
    var mdnsActive: Bool = true
    var files: [ProviderFile]? = nil
    var sshEnabled: Bool? = nil
    var sshRules: [ProviderSSHRule]? = nil
    var fileAutoAcceptPeers: [String]? = nil
    var connectionWarning: String? = nil
    var quicFqCodel: Bool? = nil
    var inboundPolicy: ProviderInboundPolicy? = nil
    var blocked: [String]? = nil
    var invitations: [ProviderInvitation]? = nil
    var exitNodes: [ProviderExitNodeNetwork] = []
    var networkGroups: [ProviderNetworkGroup] = []

    var exitSelected: Bool { exitNodes.contains { $0.using != nil } }

    /// Ordered group names from the daemon (`created_at` order), plus any group
    /// referenced on a network that is not listed explicitly.
    var orderedGroups: [String] {
        var list = networkGroups.map(\.name)
        for net in networks {
            if let group = net.group, !group.isEmpty,
               !list.contains(where: { $0.caseInsensitiveCompare(group) == .orderedSame }) {
                list.append(group)
            }
        }
        return list
    }
}

struct ProviderNetworkGroup: Codable, Equatable, Identifiable {
    var name: String
    var createdAt: UInt64 = 0

    var id: String { name }
}

struct ProviderExitNodeNetwork: Codable, Equatable {
    var network: String
    var using: String?
    var available: [String]
    var refused: [String]
    var problem: String?
}

/// A pending invitation a coordinator delivered to this Mac.
struct ProviderInvitation: Codable, Equatable, Identifiable {
    var id: String
    var network: String
    var coordinator: String
}

struct ProviderSSHRule: Codable, Equatable, Identifiable {
    var network: String
    var peer: String
    var users: [String]

    var id: String { "\(network):\(peer)" }
    var accounts: String {
        if users.isEmpty { return "Any account except root" }
        if users.contains("*") { return "Any account, including root" }
        return users.joined(separator: ", ")
    }
}

struct ProviderFile: Codable, Equatable, Identifiable {
    enum State: String, Codable { case pending, transferring, received }
    var transferId: UInt64
    var peer: String
    var filename: String
    var size: UInt64
    var state: State
    var transferred: UInt64 = 0
    var destination: String? = nil

    var id: String { "\(state.rawValue):\(transferId)" }
}

enum TunnelOwner {
    static let key = "ownerUID"

    static func uid(in configuration: [String: Any]?) -> UInt32? {
        guard let number = configuration?[key] as? NSNumber,
              let uid = UInt32(number.stringValue), uid > 0 else { return nil }
        return uid
    }
}

struct ProviderMachine: Codable, Equatable, Identifiable {
    var identity: String
    var hostname: String
    var ipv6: String
    var state: String
    var networks: [String]

    var id: String { identity }
}

struct ProviderConnectionRequest: Codable, Equatable, Identifiable {
    var id: String
    var hostname: String?
    var waitingSecs: UInt64
}

struct ProviderJoinRequest: Codable, Equatable, Identifiable {
    var network: String
    var id: String
    var hostname: String?
    var waitingSecs: UInt64
}

struct ProviderNetwork: Codable, Equatable, Identifiable {
    var name: String
    var hostname: String
    var ipv6: String
    var role: String
    var peers: [ProviderPeer]
    var pendingSuggestions: Int = 0
    var autoAcceptFirewall: Bool = false
    var group: String? = nil

    var id: String { name }
}

struct ProviderPeer: Codable, Equatable, Identifiable {
    var hostname: String
    var ipv6: String
    var state: String
    var latencyMs: UInt32?
    var isOwnDevice: Bool
    var identity: String? = nil

    var id: String { ipv6 }

    func domain(in network: String) -> String { "\(hostname).\(network).ray" }
}
