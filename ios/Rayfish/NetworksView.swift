import SwiftUI

private enum IOSGroupEdit: Identifiable {
    case create
    case rename(String)
    var id: String {
        switch self {
        case .create: return "create"
        case let .rename(name): return "rename:\(name)"
        }
    }
}

private struct IOSGroupTarget: Identifiable {
    let name: String
    var id: String { name }
}

struct NetworksView: View {
    @EnvironmentObject private var model: AppModel
    @State private var adding = false
    @State private var showingFirewall = false
    @State private var searchQuery = ""
    @State private var invite: SharedCode?
    @State private var groupEdit: IOSGroupEdit?
    @State private var assigningGroup: IOSGroupTarget?
    @State private var movingNetwork: NetworkDetail?
    @State private var deletingGroup: IOSGroupTarget?
    @State private var collapsedGroups: Set<String> = []

    private func sameGroup(_ a: String?, _ b: String) -> Bool {
        guard let a else { return false }
        return a.caseInsensitiveCompare(b) == .orderedSame
    }

    private func networkMatches(_ network: NetworkDetail, query: String) -> Bool {
        if query.isEmpty { return true }
        return network.name.lowercased().contains(query)
            || (network.group ?? "ungrouped").lowercased().contains(query)
            || network.hostname.lowercased().contains(query)
            || (network.domain?.lowercased().contains(query) ?? false)
            || network.ipv6.lowercased().contains(query)
            || network.peers.contains { peer in
                peer.hostname.lowercased().contains(query)
                    || peer.ipv6.lowercased().contains(query)
                    || peer.nodeId.lowercased().contains(query)
                    || (peer.domain(in: network)?.lowercased().contains(query) ?? false)
            }
    }

    var body: some View {
        let networks = model.snapshot.networks
        let groups = model.snapshot.orderedGroups
        let running = model.tunnelState == .on
        let hasPendingSuggestions = networks.contains { $0.pendingSuggestions > 0 }
        let showFilter = networks.count >= 3 || networks.reduce(0) { $0 + $1.peers.count } >= 8 || !groups.isEmpty
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filteredNetworks = query.isEmpty ? networks : networks.filter { networkMatches($0, query: query) }
        ScrollView {
            VStack(spacing: 12) {
                BrandHeader(title: "Networks") {
                    HStack(spacing: 8) {
                        Button {
                            showingFirewall = true
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "shield.lefthalf.filled")
                                    .font(.system(size: 13, weight: .semibold))
                                Text("Firewall")
                                    .font(Rf.semibold(14))
                                if hasPendingSuggestions {
                                    Dot(color: Rf.amber, size: 6)
                                }
                            }
                        }
                        .buttonStyle(PillStyle(outline: true))
                        .frame(height: 34)
                        Button("+ Group") { groupEdit = .create }
                            .buttonStyle(PillStyle(outline: true))
                            .font(Rf.semibold(14))
                            .frame(height: 34)
                        Button("Add") { adding = true }.buttonStyle(PillStyle()).font(Rf.semibold(14))
                            .frame(height: 34)
                    }
                }
                if showFilter {
                    RayfishField("Filter groups, networks, or peers", text: $searchQuery)
                }
                if networks.isEmpty && groups.isEmpty {
                    SectionCard {
                        Text(model.loaded ? "No networks yet. Add one to get started." : "Starting…")
                            .font(Rf.text()).foregroundStyle(Rf.muted)
                        if model.loaded {
                            PillButton("Join or create a network") { adding = true }.padding(.top, 10)
                        }
                    }
                } else if groups.isEmpty {
                    if filteredNetworks.isEmpty {
                        SectionCard {
                            Text("No networks or peers match \"\(searchQuery)\".")
                                .font(Rf.text()).foregroundStyle(Rf.muted)
                        }
                    } else {
                        ForEach(filteredNetworks) { network in
                            networkLink(network, running: running)
                        }
                    }
                } else {
                    ForEach(groups, id: \.self) { groupName in
                        let members = networks.filter { sameGroup($0.group, groupName) }
                        let groupMatches = !query.isEmpty && groupName.lowercased().contains(query)
                        let visible = groupMatches ? members : members.filter { networkMatches($0, query: query) }
                        if query.isEmpty || groupMatches || !visible.isEmpty {
                            let collapsed = query.isEmpty && collapsedGroups.contains(groupName)
                            SectionCard {
                                HStack(spacing: 8) {
                                    Button {
                                        if collapsedGroups.contains(groupName) {
                                            collapsedGroups.remove(groupName)
                                        } else {
                                            collapsedGroups.insert(groupName)
                                        }
                                    } label: {
                                        HStack(spacing: 8) {
                                            Image(systemName: collapsed ? "chevron.right" : "chevron.down")
                                                .font(.system(size: 11, weight: .semibold))
                                                .foregroundStyle(Rf.faint)
                                                .frame(width: 12)
                                            Image(systemName: "folder")
                                                .font(.system(size: 13))
                                                .foregroundStyle(Rf.rose400)
                                            RowTitle(groupName)
                                            Text("\(members.count)")
                                                .font(Rf.mono(12))
                                                .foregroundStyle(Rf.faint)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    Spacer()
                                    Menu {
                                        Button("Assign networks...") { assigningGroup = IOSGroupTarget(name: groupName) }
                                        Button("Rename group...") { groupEdit = .rename(groupName) }
                                        Divider()
                                        Button("Delete group...", role: .destructive) { deletingGroup = IOSGroupTarget(name: groupName) }
                                    } label: {
                                        Image(systemName: "ellipsis")
                                            .font(.system(size: 14, weight: .semibold))
                                            .foregroundStyle(Rf.muted)
                                            .frame(width: 28, height: 28)
                                    }
                                }
                                if !collapsed {
                                    if visible.isEmpty {
                                        HStack {
                                            Text("No networks yet")
                                                .font(Rf.text(13))
                                                .foregroundStyle(Rf.faint)
                                            Spacer()
                                            Button("Assign") { assigningGroup = IOSGroupTarget(name: groupName) }
                                                .buttonStyle(PillStyle(outline: true))
                                                .font(Rf.semibold(12))
                                                .frame(height: 28)
                                        }
                                        .padding(.top, 8)
                                    } else {
                                        VStack(spacing: 8) {
                                            ForEach(visible) { network in
                                                networkLink(network, running: running)
                                            }
                                        }
                                        .padding(.top, 8)
                                    }
                                }
                            }
                        }
                    }
                    let ungrouped = networks.filter { $0.group == nil }
                    let visibleUngrouped = query.isEmpty ? ungrouped : ungrouped.filter { networkMatches($0, query: query) }
                    if !visibleUngrouped.isEmpty {
                        let collapsed = query.isEmpty && collapsedGroups.contains("__ungrouped__")
                        SectionCard {
                            HStack(spacing: 8) {
                                Button {
                                    if collapsedGroups.contains("__ungrouped__") {
                                        collapsedGroups.remove("__ungrouped__")
                                    } else {
                                        collapsedGroups.insert("__ungrouped__")
                                    }
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: collapsed ? "chevron.right" : "chevron.down")
                                            .font(.system(size: 11, weight: .semibold))
                                            .foregroundStyle(Rf.faint)
                                            .frame(width: 12)
                                        Image(systemName: "tray")
                                            .font(.system(size: 13))
                                            .foregroundStyle(Rf.faint)
                                        Text("Ungrouped")
                                            .font(Rf.semibold(14))
                                            .foregroundStyle(Rf.muted)
                                        Text("\(ungrouped.count)")
                                            .font(Rf.mono(12))
                                            .foregroundStyle(Rf.faint)
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                Spacer()
                            }
                            if !collapsed {
                                VStack(spacing: 8) {
                                    ForEach(visibleUngrouped) { network in
                                        networkLink(network, running: running)
                                    }
                                }
                                .padding(.top, 8)
                            }
                        }
                    }
                }
                ForEach(model.snapshot.pendingNetworks, id: \.self) { name in
                    SectionCard {
                        HStack(spacing: 10) {
                            Dot(color: Rf.faint)
                            VStack(alignment: .leading, spacing: 2) {
                                RowTitle(name)
                                RowSubtitle("waiting for approval")
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
        .rayfishPage()
        .statusBarBackdrop()
        .toolbar(.hidden, for: .navigationBar)
        .navigationDestination(for: String.self) { name in
            NetworkDetailView(name: name)
        }
        .navigationDestination(isPresented: $showingFirewall) {
            FirewallView()
        }
        .sheet(isPresented: $adding) { AddNetworkSheet() }
        .sheet(item: $invite) { CodeSheet(code: $0) }
        .sheet(item: $groupEdit) { mode in IOSGroupEditSheet(mode: mode) }
        .sheet(item: $assigningGroup) { target in IOSGroupAssignSheet(groupName: target.name) }
        .sheet(item: $movingNetwork) { network in MoveNetworkGroupSheet(network: network) }
        .alert(
            "Delete \"\(deletingGroup?.name ?? "group")\"?",
            isPresented: Binding(get: { deletingGroup != nil }, set: { if !$0 { deletingGroup = nil } })
        ) {
            Button("Delete group", role: .destructive) {
                if let target = deletingGroup {
                    Task { await model.perform(.deleteNetworkGroup(name: target.name), success: "Deleted \"\(target.name)\"") }
                }
                deletingGroup = nil
            }
            Button("Cancel", role: .cancel) { deletingGroup = nil }
        } message: {
            let count = deletingGroup.map { target in
                networks.filter { sameGroup($0.group, target.name) }.count
            } ?? 0
            Text(count > 0
                 ? "Its \(count) network\(count == 1 ? "" : "s") will stay connected and move to Ungrouped."
                 : "This empty group will be removed.")
        }
    }

    @ViewBuilder
    private func networkLink(_ network: NetworkDetail, running: Bool) -> some View {
        NavigationLink(value: network.name) {
            NetworkRow(network: network, running: running)
        }
        .buttonStyle(.plain)
        .contextMenu {
            if let domain = network.domain { Text(domain) }
            Button("Move to group...") { movingNetwork = network }
            Button("Invite") { Task { invite = await model.invite(network.name) } }
            Button("Copy address") { model.copy(network.domain ?? network.ipv6, toast: "Address copied") }
            Button("Firewall") { showingFirewall = true }
        }
    }
}

struct NetworkRow: View {
    var network: NetworkDetail
    var running: Bool

    var body: some View {
        SectionCard {
            HStack(spacing: 10) {
                Dot(color: dot)
                VStack(alignment: .leading, spacing: 2) {
                    RowTitle(network.name)
                    RowSubtitle("\(network.hostname.isEmpty ? "unknown" : network.hostname) · \(line)")
                }
                Spacer()
                if network.pendingSuggestions > 0 {
                    HStack(spacing: 4) {
                        Dot(color: Rf.amber, size: 6)
                        Text("\(network.pendingSuggestions) rule\(network.pendingSuggestions == 1 ? "" : "s")")
                            .font(Rf.mono(11))
                            .foregroundStyle(Rf.amber)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Rf.amber.opacity(0.12))
                    .clipShape(Capsule())
                }
                Image(systemName: "chevron.right").font(.system(size: 13)).foregroundStyle(Rf.faint)
            }
        }
        .contentShape(Rectangle())
    }

    /// Amber while a saved network is restoring, red when it failed or the
    /// tunnel is off, green once a peer is reachable, grey when nobody is.
    private var dot: Color {
        if network.state == .connecting { return Rf.amber }
        if network.state == .notConnected || !running { return Rf.rose500 }
        return network.peersOnline > 0 ? Rf.emerald : Rf.faint
    }

    private var line: String {
        switch network.state {
        case .connecting: "connecting…"
        case .notConnected: network.reason.map { "not connected · \($0)" } ?? "not connected"
        case .connected:
            running ? "\(network.peersOnline) peer\(network.peersOnline == 1 ? "" : "s") online" : "offline"
        }
    }
}

struct AddNetworkSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var name = ""
    @State private var scanning = false
    /// Joining dials the coordinator and can take a while, so the sheet stays
    /// up with a spinner until the tunnel answers.
    @State private var submitting = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                SectionLabel("Join or pair")
                RayfishField("Invite or pairing code", text: $code)
                    .disabled(submitting)
                HStack(spacing: 8) {
                    PillButton("Continue", busy: submitting) { submit(code) }
                    PillButton("Scan", outline: true) { scanning = true }
                        .disabled(submitting)
                }
                SectionLabel("Create a network").padding(.top, 14)
                RayfishField("Network name (optional)", text: $name)
                    .disabled(submitting)
                PillButton("Create network") {
                    let trimmed = name.trimmingCharacters(in: .whitespaces)
                    dismiss()
                    Task { await model.perform(.create(name: trimmed.isEmpty ? nil : trimmed)) }
                }
                .disabled(submitting)
            }
            .padding(20)
        }
        .rayfishPage()
        .presentationDetents([.medium, .large])
        .interactiveDismissDisabled(submitting)
        .sheet(isPresented: $scanning) {
            QRScannerSheet { scanned in
                scanning = false
                submit(scanned)
            }
        }
    }

    private func submit(_ input: String) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            model.toast = "Enter a code first"
            return
        }
        submitting = true
        Task {
            await model.perform(.submitCode(trimmed))
            submitting = false
            dismiss()
        }
    }
}

private struct IOSGroupEditSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let mode: IOSGroupEdit
    @State private var name: String
    @State private var selected: Set<String> = []

    init(mode: IOSGroupEdit) {
        self.mode = mode
        switch mode {
        case .create: _name = State(initialValue: "")
        case let .rename(existing): _name = State(initialValue: existing)
        }
    }

    private var isRename: Bool {
        if case .rename = mode { return true }
        return false
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                SectionLabel(isRename ? "Rename group" : "New group")
                RayfishField("e.g. Company A, Work, Personal", text: $name)
                if !isRename && !model.snapshot.networks.isEmpty {
                    SectionLabel("Assign networks (optional)").padding(.top, 8)
                    ForEach(model.snapshot.networks) { net in
                        let checked = selected.contains(net.name)
                        Button {
                            if checked { selected.remove(net.name) } else { selected.insert(net.name) }
                        } label: {
                            HStack {
                                Image(systemName: checked ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(checked ? Rf.rose400 : Rf.faint)
                                Text(net.name).font(Rf.semibold(14)).foregroundStyle(Rf.heading)
                                Spacer()
                                Text(net.group.map { "in \($0)" } ?? "ungrouped")
                                    .font(Rf.mono(11)).foregroundStyle(Rf.faint)
                            }
                            .padding(.vertical, 6)
                        }
                        .buttonStyle(.plain)
                    }
                }
                PillButton(isRename ? "Rename" : "Create group") {
                    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    dismiss()
                    Task {
                        switch mode {
                        case .create:
                            await model.perform(.createNetworkGroup(name: trimmed, networks: Array(selected)), success: "Created \"\(trimmed)\"")
                        case let .rename(old):
                            await model.perform(.renameNetworkGroup(name: old, newName: trimmed), success: "Renamed to \"\(trimmed)\"")
                        }
                    }
                }
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .padding(.top, 6)
            }
            .padding(20)
        }
        .rayfishPage()
        .presentationDetents([.medium, .large])
    }
}

private struct IOSGroupAssignSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let groupName: String
    @State private var selected: Set<String> = []
    @State private var initialized = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                SectionLabel("Assign networks to \"\(groupName)\"")
                ForEach(model.snapshot.networks) { net in
                    let checked = selected.contains(net.name)
                    Button {
                        if checked { selected.remove(net.name) } else { selected.insert(net.name) }
                    } label: {
                        HStack {
                            Image(systemName: checked ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(checked ? Rf.rose400 : Rf.faint)
                            Text(net.name).font(Rf.semibold(14)).foregroundStyle(Rf.heading)
                            Spacer()
                            let tag: String = {
                                if let g = net.group {
                                    return g.caseInsensitiveCompare(groupName) == .orderedSame ? "in this group" : "in \(g)"
                                }
                                return "ungrouped"
                            }()
                            Text(tag).font(Rf.mono(11)).foregroundStyle(Rf.faint)
                        }
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.plain)
                }
                PillButton("Save") {
                    dismiss()
                    Task {
                        await model.perform(.assignGroupNetworks(group: groupName, networks: Array(selected)), success: "Updated \"\(groupName)\"")
                    }
                }
                .padding(.top, 6)
            }
            .padding(20)
        }
        .rayfishPage()
        .presentationDetents([.medium, .large])
        .onAppear {
            guard !initialized else { return }
            initialized = true
            selected = Set(model.snapshot.networks.filter {
                $0.group?.caseInsensitiveCompare(groupName) == .orderedSame
            }.map(\.name))
        }
    }
}

struct MoveNetworkGroupSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let network: NetworkDetail
    @State private var newGroup = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                SectionLabel("Move \"\(network.name)\"")
                Button {
                    dismiss()
                    Task { await model.perform(.setNetworkGroup(network: network.name, group: nil), success: "Removed from group") }
                } label: {
                    HStack {
                        Image(systemName: network.group == nil ? "checkmark" : "tray")
                            .foregroundStyle(network.group == nil ? Rf.rose400 : Rf.faint)
                            .frame(width: 18)
                        Text("Ungrouped").font(Rf.semibold(14)).foregroundStyle(Rf.muted)
                        Spacer()
                    }
                    .padding(.vertical, 6)
                }
                .buttonStyle(.plain)
                ForEach(model.snapshot.orderedGroups, id: \.self) { groupName in
                    let isCurrent = network.group?.caseInsensitiveCompare(groupName) == .orderedSame
                    Button {
                        dismiss()
                        Task { await model.perform(.setNetworkGroup(network: network.name, group: groupName), success: "Moved to \"\(groupName)\"") }
                    } label: {
                        HStack {
                            Image(systemName: isCurrent ? "checkmark" : "folder")
                                .foregroundStyle(isCurrent ? Rf.rose400 : Rf.faint)
                                .frame(width: 18)
                            Text(groupName).font(Rf.semibold(14)).foregroundStyle(Rf.heading)
                            Spacer()
                        }
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.plain)
                }
                SectionLabel("Or create a new group").padding(.top, 8)
                RayfishField("e.g. Company A", text: $newGroup)
                PillButton("Create & move") {
                    let trimmed = newGroup.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    dismiss()
                    Task { await model.perform(.setNetworkGroup(network: network.name, group: trimmed), success: "Moved to \"\(trimmed)\"") }
                }
                .disabled(newGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(20)
        }
        .rayfishPage()
        .presentationDetents([.medium, .large])
    }
}
