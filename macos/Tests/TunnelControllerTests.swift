import Foundation
import NetworkExtension

@main
struct TunnelControllerTests {
    @MainActor
    static func main() async {
        setbuf(stdout, nil)
        await startupConnectsAndLoadsPreviewFixtures()
        await createJoinInviteAndLeaveFlows()
        await networkGroupsFlows()
        await networkFormDisplaysBusyAndErrorStates()
        await firewallSettingsAndFileFlows()
        await staleFirewallRemovalDoesNothing()
        await disconnectAndQuitCleanState()
        print("PASS: TunnelController and MockBackend flows")
    }

    @MainActor
    private static func makeController(
        connectsOnStartup: Bool = true,
        slowActionDelay: Duration = .zero
    ) -> TunnelController {
        TunnelController(backend: MockBackend(
            connectsOnStartup: connectsOnStartup,
            connectDelay: .zero,
            slowActionDelay: slowActionDelay
        ))
    }

    @MainActor
    private static func startupConnectsAndLoadsPreviewFixtures() async {
        let controller = makeController()
        precondition(!controller.supportsSystemServices)
        precondition(controller.connectionStatus == .disconnected)

        await controller.startup()
        precondition(controller.isConnected)
        precondition(controller.status?.networks.count == 2)
        precondition(controller.firewall?.rules.count == 1)
        precondition(controller.error == nil)

        // Clean up polling task before controller leaves scope.
        let quit = await controller.prepareToQuit()
        precondition(quit)
        precondition(!controller.isConnected)
        precondition(controller.status == nil)
    }

    @MainActor
    private static func createJoinInviteAndLeaveFlows() async {
        let controller = makeController()
        await controller.connect()
        precondition(controller.isConnected)

        let created = await controller.create(name: "alpha", hostname: "my-mac")
        precondition(created)
        precondition(controller.status?.networks.contains(where: { $0.name == "alpha" && $0.hostname == "my-mac" }) == true)

        let code = await controller.invite(network: "alpha")
        precondition(code?.contains("alpha") == true)

        let joined = await controller.join(code: "sample-invite-code", hostname: "laptop")
        precondition(joined)
        precondition(controller.status?.networks.contains(where: { $0.role == "member" && $0.hostname == "laptop" }) == true)

        let badJoin = await controller.join(code: "invalid", hostname: nil)
        precondition(!badJoin)
        precondition(controller.error == "Invalid invite code.")
        await controller.refresh()
        precondition(controller.error == "Invalid invite code.", "a status poll keeps command errors")

        await controller.leave(network: "alpha")
        precondition(controller.status?.networks.contains(where: { $0.name == "alpha" }) == false)

        _ = await controller.prepareToQuit()
    }

    @MainActor
    private static func networkGroupsFlows() async {
        let controller = makeController()
        await controller.connect()

        let created = await controller.createNetworkGroup(name: "Work", networks: ["studio"])
        precondition(created)
        precondition(controller.status?.orderedGroups == ["Work"])
        precondition(controller.status?.networks.first(where: { $0.name == "studio" })?.group == "Work")

        let renamed = await controller.renameNetworkGroup(name: "Work", newName: "Team")
        precondition(renamed)
        precondition(controller.status?.orderedGroups == ["Team"])
        precondition(controller.status?.networks.first(where: { $0.name == "studio" })?.group == "Team")

        await controller.setNetworkGroup(network: "studio", group: nil)
        precondition(controller.status?.networks.first(where: { $0.name == "studio" })?.group == nil)

        await controller.deleteNetworkGroup(name: "Team")
        precondition(controller.status?.orderedGroups.isEmpty == true)

        _ = await controller.prepareToQuit()
    }

    @MainActor
    private static func networkFormDisplaysBusyAndErrorStates() async {
        let controller = makeController(slowActionDelay: .milliseconds(50))
        await controller.connect()

        let form = NetworkForm(action: .join)
        form.input = "fail-code"
        let failed = await form.submit(using: controller)
        precondition(!failed)
        precondition(!form.isSubmitting)
        precondition(form.error == "Invalid invite code.")

        form.input = "good-code"
        precondition(form.error == nil)
        let succeeded = await form.submit(using: controller)
        precondition(succeeded)
        precondition(!form.isSubmitting)

        _ = await controller.prepareToQuit()
    }

    @MainActor
    private static func staleFirewallRemovalDoesNothing() async {
        let controller = makeController()
        await controller.connect()
        for port in ["80", "443"] {
            _ = await controller.addFirewallRule(
                direction: "in", action: "allow", protocolName: "tcp", port: port, peer: nil, network: nil)
        }
        let shown = controller.firewall!.rules
        precondition(shown.count == 3)

        // The list shifts while the question about rule 1 is on screen.
        await controller.removeFirewallRule(shown[0], at: 0)
        await controller.removeFirewallRule(shown[1], at: 1)
        precondition(controller.firewall?.rules == Array(shown.dropFirst()))
        precondition(controller.error != nil)

        await controller.removeFirewallRule(shown[1], at: 0)
        precondition(controller.firewall?.rules == [shown[2]])

        _ = await controller.prepareToQuit()
    }

    @MainActor
    private static func firewallSettingsAndFileFlows() async {
        let controller = makeController()
        await controller.connect()

        let added = await controller.addFirewallRule(
            direction: "in", action: "allow", protocolName: "tcp",
            port: "443", peer: "nas-box", network: "home-lab"
        )
        precondition(added)
        precondition(controller.firewall?.rules.count == 2)

        await controller.acceptFirewallSuggestions(network: "studio")
        precondition(controller.firewall?.rules.count == 3)
        precondition(controller.status?.networks.first(where: { $0.name == "studio" })?.pendingSuggestions == 0)

        await controller.acceptInvitation(id: "inv-design-1")
        precondition(controller.status?.networks.contains(where: { $0.name == "design-team" }) == true)
        precondition(controller.firewall?.networks.contains(where: { $0.network == "design-team" }) == true)

        await controller.setSetting(.dns, enabled: false)
        precondition(controller.status?.dnsEnabled == false)

        controller.setLaunchAtLogin(true)
        precondition(controller.launchAtLoginEnabled)

        if let pendingFile = controller.status?.files?.first(where: { $0.state == .pending }) {
            await controller.acceptFile(pendingFile, directory: URL(fileURLWithPath: "/tmp"))
            let updated = controller.status?.files?.first(where: { $0.transferId == pendingFile.transferId })
            precondition(updated?.state == .transferring)
            await controller.refresh()
            await controller.refresh()
            let finished = controller.status?.files?.first(where: { $0.transferId == pendingFile.transferId })
            precondition(finished?.state == .received)
        } else {
            preconditionFailure("Expected a pending preview file")
        }

        _ = await controller.prepareToQuit()
    }

    @MainActor
    private static func disconnectAndQuitCleanState() async {
        let controller = makeController()
        await controller.connect()
        precondition(controller.isConnected)

        await controller.disconnect()
        precondition(controller.connectionStatus == .disconnected)
        precondition(controller.status == nil)
        precondition(controller.firewall == nil)

        await controller.connect()
        precondition(controller.isConnected)
        _ = await controller.prepareToQuit()
    }
}
