import AppKit
import SwiftUI
import UniformTypeIdentifiers

@main struct PharosApp: App {
    @NSApplicationDelegateAdaptor(PharosAppDelegate.self) private var delegate
    @StateObject private var model = PharosModel()
    var body: some Scene {
        WindowGroup("Pharos") {
            PharosView().environmentObject(model).onAppear { delegate.model = model }
                .frame(minWidth:620, minHeight:520)
        }.commands {
            CommandGroup(replacing:.appInfo) {
                Button("About Pharos") { delegate.showAbout() }
            }
            CommandGroup(replacing:.newItem) {}
        }
    }
}

final class PharosAppDelegate: NSObject, NSApplicationDelegate {
    weak var model: PharosModel?
    private var aboutWindow: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let image = NSImage(named: "PharosDockLogo") else { return }
        let view = NSImageView(frame:NSRect(origin:.zero, size:NSApp.dockTile.size))
        view.image = image
        view.imageScaling = .scaleProportionallyUpOrDown
        NSApp.dockTile.contentView = view
        NSApp.dockTile.display()
    }

    func showAbout() {
        if aboutWindow == nil {
            let window = NSWindow(contentRect:NSRect(x:0, y:0, width:740, height:390),
                                  styleMask:[.titled, .closable], backing:.buffered, defer:false)
            window.title = "About Pharos"
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView:PharosAboutView())
            window.center()
            aboutWindow = window
        }
        aboutWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model, model.working else { return .terminateNow }
        model.stopForQuit { sender.reply(toApplicationShouldTerminate:true) }
        return .terminateLater
    }
}

struct PharosAboutView: View {
    private var version: String {
        (Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String) ?? ""
    }

    var body: some View {
        HStack(spacing:32) {
            Image("PharosAboutArtwork")
                .resizable().aspectRatio(contentMode:.fit)
                .frame(width:300, height:300)
                .accessibilityLabel("Pharos lighthouse and circuit artwork")
            VStack(alignment:.leading, spacing:14) {
                Text("Pharos").font(.system(size:32, weight:.semibold, design:.rounded))
                if !version.isEmpty { Text("Version \(version)").foregroundColor(.secondary) }
                Text("Experimental binary analysis")
                    .font(.headline)
                Text("Analysis is local and experimental. Reconstructed C and inferred boundaries are not verified original source.")
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal:false, vertical:true)
                Spacer(minLength:0)
            }
            .padding(.vertical, 22)
        }
        .padding(32)
        .frame(width:740, height:390)
    }
}

struct PharosView: View {
    @EnvironmentObject var model: PharosModel
    private let gold = Color(red:0.82, green:0.65, blue:0.37)
    var body: some View {
        VStack(alignment:.leading, spacing:20) {
            HStack(spacing:18) {
                Image("PharosDockLogo").resizable().aspectRatio(contentMode:.fit).frame(width:90, height:90)
                VStack(alignment:.leading, spacing:4) {
                    Text("Pharos").font(.system(size:32, weight:.semibold, design:.rounded))
                    Text("Experimental binary analysis").font(.headline).foregroundColor(.secondary)
                }
                Spacer()
            }
            Divider()
            VStack(alignment:.leading, spacing:10) {
                HStack(alignment:.center, spacing:10) {
                    if model.opening || model.working { ProgressView().controlSize(.small) }
                    Text(model.phase).font(.headline)
                    Spacer()
                    if model.working { Text(duration(model.elapsed)).monospacedDigit().foregroundColor(.secondary) }
                }
                if !model.specimen.isEmpty { Text(model.specimen).lineLimit(3).textSelection(.enabled) }
                if model.functionCount > 0 { Text("\(model.functionCount) requested \(model.functionCount == 1 ? "function" : "functions")").foregroundColor(.secondary) }
                if !model.outcomeSummary.isEmpty { Text(model.outcomeSummary).foregroundColor(.secondary) }
                if let message = model.errorMessage { Text(message).foregroundColor(.red).textSelection(.enabled) }
            }.frame(maxWidth:.infinity, alignment:.leading).padding(18)
                .background(RoundedRectangle(cornerRadius:14).fill(Color.primary.opacity(0.045)))
            HStack(spacing:12) {
                Button("Open Request…") { model.chooseRequest() }.disabled(model.working || model.opening)
                Button("Open Binary…") { model.chooseBinary() }.disabled(model.working || model.opening)
                if model.working { Button("Stop") { model.stop() }.keyboardShortcut(.cancelAction) }
                else if model.readyFolder == nil && (model.functionCount > 0 || model.hasPendingPEF) { Button("Analyse") { model.analyse() }.buttonStyle(.borderedProminent).tint(gold) }
                if model.readyFolder != nil { Button("Show Return Folder") { model.showReturn() }.buttonStyle(.borderedProminent).tint(gold) }
                Spacer()
                if model.hasLogs { Button("Show Logs") { model.showLogs() } }
            }
            Spacer(minLength:0)
            Text("Analysis is local and experimental. Reconstructed C and inferred boundaries are not verified original source.")
                .font(.footnote).foregroundColor(.secondary)
            Text("Drop an acquisition folder here, or choose Open Request or Open Binary.")
                .font(.footnote).foregroundColor(model.isDropTargeted ? gold : .secondary)
        }.padding(28)
         .onDrop(of:[UTType.fileURL], isTargeted:$model.isDropTargeted) { providers in
             guard !model.working, let provider = providers.first else { return false }
             _ = provider.loadObject(ofClass:URL.self) { url, _ in if let url { DispatchQueue.main.async { model.open(url) } } }
             return true
         }
    }
    private func duration(_ seconds: Int) -> String {
        let hours = seconds / 3600, minutes = (seconds % 3600) / 60, remainder = seconds % 60
        return hours > 0 ? String(format:"%d:%02d:%02d",hours,minutes,remainder) : String(format:"%02d:%02d",minutes,remainder)
    }
}
