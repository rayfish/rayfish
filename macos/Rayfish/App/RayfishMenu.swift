import AppKit
import Combine
import SwiftUI

@MainActor
final class RayfishMenu: NSObject, NSMenuDelegate {
    private let controller: TunnelController
    private let openWindow: () -> Void
    private let updateReady: () -> String?
    private let restartUpdate: () -> Void
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let header = NSMenuItem()
    private var observation: AnyCancellable?
    private var updateScheduled = false

    init(controller: TunnelController, menu: NSMenu = NSMenu(),
         updateReady: @escaping () -> String? = { nil }, restartUpdate: @escaping () -> Void = {},
         openWindow: @escaping () -> Void) {
        self.controller = controller
        self.openWindow = openWindow
        self.updateReady = updateReady
        self.restartUpdate = restartUpdate
        super.init()
        let image = NSImage(named: "MenuBarIcon")?.copy() as? NSImage
        image?.size = NSSize(width: 18, height: 18)
        image?.isTemplate = true
        statusItem.button?.image = image
        statusItem.button?.setAccessibilityLabel("Rayfish")
        menu.autoenablesItems = false
        menu.delegate = self
        statusItem.menu = menu
        // A custom menu view preserves the real switch; SwiftUI menu toggles become checkmarks.
        let view = NSHostingView(rootView: RayfishConnectionSwitch(controller: controller))
        view.frame.size = view.fittingSize
        // Stretch with the menu so the switch stays at its right edge.
        view.autoresizingMask = [.width]
        header.view = view
        header.identifier = .init("connection")
        update(menu)
        observation = controller.objectWillChange.sink { [weak self] in
            guard let self, !self.updateScheduled else { return }
            self.updateScheduled = true
            // Published values change after this notification. Also run while
            // AppKit is tracking a menu, rather than waiting for it to close.
            RunLoop.main.perform(inModes: [.common, .eventTracking]) { [weak self] in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.updateScheduled = false
                    if let menu = self.statusItem.menu { self.update(menu) }
                }
            }
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) { update(menu) }

    private func update(_ menu: NSMenu) {
        var items = [header, separator("header-end")]

        if let status = controller.status {
            let copy = item("Copy This Mac's IP Address", action: #selector(copyAddress(_:)))
            copy.representedObject = status.ipv6
            copy.toolTip = status.ipv6
            items.append(copy)
            items.append(separator("address-end"))
            items.append(item("Networks"))
            let groups = status.orderedGroups
            if status.networks.isEmpty && groups.isEmpty {
                items.append(item("No networks yet"))
            } else if groups.isEmpty {
                for network in status.networks {
                    items.append(networkMenuItem(network))
                }
            } else {
                for groupName in groups {
                    let members = status.networks.filter {
                        $0.group?.caseInsensitiveCompare(groupName) == .orderedSame
                    }
                    let groupEntry = item("\(menuName(groupName)) (\(members.count))", id: "group:\(groupName)")
                    groupEntry.toolTip = groupName
                    groupEntry.isEnabled = true
                    let groupMenu = NSMenu()
                    groupMenu.autoenablesItems = false
                    if members.isEmpty {
                        groupMenu.addItem(item("No networks", id: "group-empty:\(groupName)"))
                    } else {
                        for network in members {
                            groupMenu.addItem(networkMenuItem(network))
                        }
                    }
                    groupEntry.submenu = groupMenu
                    items.append(groupEntry)
                }
                let ungrouped = status.networks.filter { $0.group == nil }
                if !ungrouped.isEmpty {
                    items.append(separator("groups-ungrouped-sep"))
                    for network in ungrouped {
                        items.append(networkMenuItem(network))
                    }
                }
            }
            items.append(separator("exit-start"))
            let exit = item("Exit Node", id: "exit-node")
            exit.isEnabled = controller.isConnected && !controller.isLoading
            let choices = NSMenu()
            choices.autoenablesItems = false
            let direct = item("Direct Connection", action: #selector(selectExitNode(_:)), id: "exit-direct")
            direct.state = status.exitSelected ? .off : .on
            direct.representedObject = ExitNodeChoice(network: status.exitNodes.first { $0.using != nil }?.network ?? "", peer: nil)
            direct.isEnabled = status.exitSelected && !controller.isLoading
            choices.addItem(direct)
            for network in status.exitNodes where !network.available.isEmpty {
                choices.addItem(separator("exit-network:\(network.network)"))
                choices.addItem(item(menuName(network.network), id: "exit-label:\(network.network)"))
                for peer in network.available where !network.refused.contains(peer) {
                    let entry = item("  \(menuName(peer))", action: #selector(selectExitNode(_:)),
                                     id: "exit:\(network.network):\(peer)")
                    entry.representedObject = ExitNodeChoice(network: network.network, peer: peer)
                    entry.isEnabled = !controller.isLoading
                    if let selected = network.using,
                       status.networks.first(where: { $0.name == network.network })?.peers.contains(where: {
                           $0.hostname == peer && $0.identity == selected
                       }) == true {
                        entry.state = .on
                    }
                    choices.addItem(entry)
                }
            }
            exit.submenu = choices
            items.append(exit)
        }
        if let activity = controller.activity {
            items.append(separator("activity-start"))
            items.append(item(activity, id: "activity"))
        }
        if let error = controller.visibleError {
            items.append(separator("error-start"))
            let entry = item("Connection Issue: Open Rayfish", action: #selector(showWindow))
            entry.toolTip = error
            items.append(entry)
        }
        items.append(separator("footer-start"))
        if let version = updateReady() {
            let update = item("Restart to Update Rayfish", action: #selector(restartForUpdate), id: "restart-update")
            update.toolTip = "Install Rayfish \(version)"
            items.append(update)
        }
        items.append(item("Open Rayfish", action: #selector(showWindow), key: "o"))
        let quit = item("Disconnect and Quit", action: #selector(NSApplication.terminate(_:)), key: "q")
        quit.target = NSApp
        items.append(quit)
        reconcile(menu, with: items)
    }

    // Keep existing rows and submenus alive so an open submenu stays open.
    private func reconcile(_ menu: NSMenu, with desired: [NSMenuItem]) {
        let identifiers = Set(desired.map(\.identifier))
        for old in menu.items where !identifiers.contains(old.identifier) { menu.removeItem(old) }
        for (index, next) in desired.enumerated() {
            let current = menu.items.first { $0.identifier == next.identifier } ?? next
            if current !== next {
                current.title = next.title
                current.isEnabled = next.isEnabled
                current.toolTip = next.toolTip
                current.representedObject = next.representedObject
                current.image = next.image
                current.state = next.state
                if let submenu = next.submenu {
                    if let existing = current.submenu { reconcile(existing, with: submenu.items) }
                    else { next.submenu = nil; current.submenu = submenu }
                } else { current.submenu = nil }
            }
            if menu.index(of: current) != index {
                current.menu?.removeItem(current)
                menu.insertItem(current, at: index)
            }
        }
    }

    private func networkMenuItem(_ network: ProviderNetwork) -> NSMenuItem {
        let count = network.peers.count == 1 ? "1 device" : "\(network.peers.count) devices"
        let entry = item("\(menuName(network.name)) (\(count))", id: "network:\(network.name)")
        entry.toolTip = network.name
        entry.isEnabled = true
        let peers = NSMenu()
        peers.autoenablesItems = false
        peers.addItem(item("\(network.hostname).\(network.name).ray", id: "hostname"))
        peers.addItem(separator("hostname-end"))
        for peer in network.peers {
            let peerEntry = item("\(menuName(peer.hostname)) (\(peer.state))", action: #selector(copyAddress(_:)), id: "peer:\(peer.ipv6)")
            peerEntry.representedObject = peer.domain(in: network.name)
            peerEntry.toolTip = "Copy \(peer.domain(in: network.name))"
            peerEntry.image = NSImage(systemSymbolName: peer.state == "idle" ? "circle" : "circle.fill",
                                      accessibilityDescription: peer.state)
            peers.addItem(peerEntry)
        }
        entry.submenu = peers
        return entry
    }

    // Long names widen the whole menu; keep both ends so similar names stay distinct.
    static let maxNameLength = 28

    static func menuName(_ name: String) -> String {
        guard name.count > maxNameLength else { return name }
        let tail = (maxNameLength - 3) / 2
        return "\(name.prefix(maxNameLength - 3 - tail))...\(name.suffix(tail))"
    }

    private func menuName(_ name: String) -> String { Self.menuName(name) }

    private func separator(_ id: String) -> NSMenuItem {
        let item = NSMenuItem.separator()
        item.identifier = .init(id)
        return item
    }

    private func item(_ title: String, action: Selector? = nil, key: String = "", id: String? = nil) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.identifier = .init(id ?? title)
        item.target = self
        item.isEnabled = action != nil
        return item
    }

    @objc private func showWindow() { openWindow() }

    @objc private func restartForUpdate() { restartUpdate() }

    @objc private func copyAddress(_ sender: NSMenuItem) {
        guard let address = sender.representedObject as? String else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(address, forType: .string)
    }

    @objc private func selectExitNode(_ sender: NSMenuItem) {
        guard let choice = sender.representedObject as? ExitNodeChoice, !choice.network.isEmpty else { return }
        Task { await controller.selectExitNode(network: choice.network, peer: choice.peer) }
    }
}

private struct ExitNodeChoice {
    let network: String
    let peer: String?
}

private struct RayfishConnectionSwitch: View {
    @ObservedObject var controller: TunnelController

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Rayfish").font(.system(size: 13, weight: .medium))
                Text(controller.connectionLabel.capitalized)
                    .font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("VPN connection", isOn: Binding(
                get: { controller.isConnected },
                set: { connected in
                    Task {
                        if connected { await controller.connect() }
                        else { await controller.disconnect() }
                    }
                }
            ))
            .toggleStyle(.switch)
            .environment(\.controlActiveState, .active)
            .labelsHidden()
            .disabled(controller.isLoading
                      || controller.connectionStatus == .connecting
                      || controller.connectionStatus == .reasserting
                      || controller.connectionStatus == .disconnecting)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .frame(minWidth: 300, maxWidth: .infinity)
    }
}
