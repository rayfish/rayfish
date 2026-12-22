import SwiftUI

@main
struct RayfishApp: App {
    @StateObject private var model = AppModel()

    init() {
        Telemetry.apply()
        Rf.applyAppearance()
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                // Compose's 14sp body text sits on a 20sp line; match it so
                // wrapped text reads the same as on Android.
                .lineSpacing(5)
        }
    }
}

enum Tab: Hashable {
    case networks, home, you
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var tab = Tab.home
    @State private var pendingLink: String?
    @State private var confirming: RayfishLink?

    var body: some View {
        Group {
            switch model.hasIdentity {
            case nil:
                Color.clear
            case false?:
                WelcomeView()
            case true?:
                tabs
            }
        }
        .rayfishPage()
        .overlay(alignment: .bottom) { ToastView() }
        .alert(
            confirming?.title ?? "",
            isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
            presenting: confirming
        ) { link in
            Button(link.action) { Task { await model.perform(.submitCode(link.uri)) } }
            Button("Cancel", role: .cancel) {}
        } message: { link in
            Text(link.message)
        }
        .task { await model.checkIdentity() }
        .onOpenURL { url in
            pendingLink = url.absoluteString
            followPendingLink()
        }
        .onChange(of: model.hasIdentity) { _, has in
            guard has == true else { return }
            Task {
                await model.launch()
                followPendingLink()
            }
        }
    }

    private var tabs: some View {
        TabView(selection: $tab) {
            NavigationStack { NetworksView() }
                .tabItem { Label("Networks", systemImage: "point.3.connected.trianglepath.dotted") }
                .tag(Tab.networks)
            NavigationStack { HomeView(openNetworks: { tab = .networks }) }
                .tabItem { Label("Home", systemImage: "house.fill") }
                .tag(Tab.home)
            NavigationStack { YouView() }
                .tabItem { Label("You", systemImage: "person.crop.circle.fill") }
                .tag(Tab.you)
        }
        .tint(Rf.rose400)
        // Poll while on screen; iOS suspends the app in the background anyway.
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            while !Task.isCancelled {
                model.refresh()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    /// Deep links wait for the identity gate, like everything that starts the node,
    /// and then for the user: any app or web page can open one.
    private func followPendingLink() {
        guard model.hasIdentity == true, let uri = pendingLink else { return }
        pendingLink = nil
        // A later link must not change the question already on screen.
        guard confirming == nil else { return }
        guard let link = RayfishLink(uri) else {
            model.toast = "Link not recognized"
            return
        }
        confirming = link
    }
}

/// A `rayfish://` link, parsed as the core parses it, so the question names
/// the action that will run.
struct RayfishLink {
    enum Verb: String {
        case join, pair
    }

    let verb: Verb
    let uri: String

    init?(_ string: String) {
        let uri = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard uri.hasPrefix("rayfish://") else { return nil }
        var rest = uri.dropFirst("rayfish://".count)
        if rest.hasSuffix("/") { rest = rest.dropLast() }
        let parts = rest.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[1].isEmpty, let verb = Verb(rawValue: String(parts[0])) else { return nil }
        self.verb = verb
        self.uri = uri
    }

    var title: String {
        verb == .pair ? "Pair this device?" : "Join a network?"
    }

    var message: String {
        switch verb {
        case .pair:
            "The other device becomes the owner identity of this one. Continue only if the other device is yours."
        case .join:
            "This device joins the network in the link. Devices in that network can then reach it. Continue only if you trust who sent the link."
        }
    }

    var action: String {
        verb == .pair ? "Pair" : "Join"
    }
}

struct ToastView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if let toast = model.toast {
            Text(toast)
                .font(Rf.text())
                .foregroundStyle(Rf.heading)
                .padding(.horizontal, 16).padding(.vertical, 12)
                .background(Rf.sheet)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Rf.cardBorder))
                .padding(.horizontal, 20).padding(.bottom, 64)
                .transition(.opacity)
                .onTapGesture { model.toast = nil }
                .task(id: toast) {
                    try? await Task.sleep(for: .seconds(3))
                    if model.toast == toast { model.toast = nil }
                }
        }
    }
}
