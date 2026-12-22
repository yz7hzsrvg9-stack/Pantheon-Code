import AppKit
import Combine
import Foundation

@MainActor final class PharosModel: ObservableObject {
    @Published var opening = false
    @Published var working = false
    @Published var phase = "Open an acquisition folder from Pantheon Code."
    @Published var specimen = ""
    @Published var functionCount = 0
    @Published var elapsed = 0
    @Published var readyFolder: URL?
    @Published var outcomeSummary = ""
    @Published var errorMessage: String?
    @Published var isDropTargeted = false
    @Published var hasPendingPEF = false
    private var packet: PharosPacket.Admitted?
    private var service: PharosService?
    private var pefService: PharosPEFService?
    private var pefInput: (PharosManual.Input, PharosPEF.Architecture, UInt64?)?
    private var startedAt: Date?
    private var timer: Timer?
    private var quitReply: (() -> Void)?

    func chooseRequest() {
        guard !working && !opening else { return }
        let panel = NSOpenPanel()
        panel.message = "Choose the acquisition folder exported by Pantheon Code."
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url { open(url) }
    }
    func chooseBinary() {
        guard !working && !opening else { return }
        let panel = NSOpenPanel()
        panel.message = "Choose a Mach-O executable, KEXT bundle or PEF file."
        panel.canChooseDirectories = true; panel.canChooseFiles = true; panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        opening = true; errorMessage = nil; readyFolder = nil; packet = nil; pefInput = nil; hasPendingPEF = false
        specimen = ""; functionCount = 0; outcomeSummary = ""; phase = "Reading binary…"
        DispatchQueue.global(qos:.userInitiated).async {
            do {
                let input = try PharosManual.read(url)
                DispatchQueue.main.async {
                    var selection = 0
                    if input.slices.count > 1 {
                        let alert = NSAlert(); alert.messageText = "Choose an architecture"
                        alert.informativeText = "Select the slice to analyse in \(input.label)."
                        alert.addButton(withTitle:"Continue"); alert.addButton(withTitle:"Cancel")
                        let popup = NSPopUpButton(frame:NSRect(x:0,y:0,width:260,height:26), pullsDown:false)
                        popup.addItems(withTitles:input.slices.map { "\($0.architecture.rawValue) (slice \($0.index))" })
                        alert.accessoryView = popup
                        guard alert.runModal() == .alertFirstButtonReturn else { self.opening = false; self.phase = "Binary selection cancelled."; return }
                        selection = popup.indexOfSelectedItem
                    }
                    let entries = NSAlert(); entries.messageText = "Choose analysis entries"
                    entries.informativeText = input.pefArchitecture == nil
                        ? "Leave blank to analyse named code entries, or enter a hexadecimal Mach-O address to analyse one entry."
                        : "Leave blank to analyse functions found by Ghidra, or enter a hexadecimal analysis address to analyse one entry."
                    entries.addButton(withTitle:"Continue"); entries.addButton(withTitle:"Cancel")
                    let field = NSTextField(frame:NSRect(x:0,y:0,width:260,height:24))
                    field.placeholderString = "Optional address, for example 0x1000"
                    entries.accessoryView = field
                    guard entries.runModal() == .alertFirstButtonReturn else { self.opening = false; self.phase = "Binary selection cancelled."; return }
                    let text = field.stringValue.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
                    let digits = text.hasPrefix("0x") ? String(text.dropFirst(2)) : text
                    let address = digits.isEmpty ? nil : UInt64(digits,radix:16)
                    guard text.isEmpty || address != nil else { self.opening = false; self.phase = "Binary could not be opened."; self.errorMessage = "Enter a valid hexadecimal address."; return }
                    if let architecture = input.pefArchitecture {
                        self.pefInput = (input,architecture,address); self.hasPendingPEF = true; self.opening = false
                        self.specimen = "\(input.label) (PEF \(architecture.label), manual)"
                        self.phase = "Ready to analyse the PEF file."; return
                    }
                    let slice = input.slices[selection]
                    self.phase = "Preparing \(slice.architecture.rawValue) request…"
                    DispatchQueue.global(qos:.userInitiated).async {
                        do {
                            let support = try FileManager.default.url(for:.applicationSupportDirectory,in:.userDomainMask,appropriateFor:nil,create:true)
                            let base = support.appendingPathComponent("Pharos/Manual Jobs",isDirectory:true)
                            try FileManager.default.createDirectory(at:base,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
                            let folder = try PharosManual.makePacket(input:input,index:slice.index,base:base,address:address)
                            DispatchQueue.main.async { self.opening = false; self.open(folder) }
                        } catch {
                            DispatchQueue.main.async { self.opening = false; self.phase = "Binary could not be opened."; self.errorMessage = error.localizedDescription }
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async { self.opening = false; self.phase = "Binary could not be opened."; self.errorMessage = error.localizedDescription }
            }
        }
    }
    func open(_ folder: URL) {
        guard !working && !opening else { return }
        opening = true; errorMessage = nil; readyFolder = nil; packet = nil; pefInput = nil; hasPendingPEF = false
        specimen = ""; functionCount = 0; outcomeSummary = ""; phase = "Checking request and retained input…"
        DispatchQueue.global(qos:.userInitiated).async {
            do {
                let admitted = try PharosPacket.read(directory:folder)
                let existing = try PharosPublication.existing(packet:admitted)
                let request = try PharosContract.parseStrictObject(admitted.request)
                let label = (request["specimen_label"] as? String) ?? "KEXT request"
                let count = (request["functions"] as? [Any])?.count ?? 0
                DispatchQueue.main.async {
                    self.opening = false; self.packet = admitted; self.specimen = label; self.functionCount = count
                    if let report = existing { self.showReady(report, folder:folder) }
                    else { self.phase = "Ready to analyse the requested functions." }
                }
            } catch {
                DispatchQueue.main.async { self.opening = false; self.phase = "Request could not be opened."; self.errorMessage = error.localizedDescription }
            }
        }
    }
    func analyse() {
        if pefInput != nil { analysePEF(); return }
        guard let packet, !working, !opening, readyFolder == nil else { return }
        do {
            let support = try FileManager.default.url(for:.applicationSupportDirectory, in:.userDomainMask, appropriateFor:nil, create:true)
            let base = support.appendingPathComponent("Pharos", isDirectory:true)
            try FileManager.default.createDirectory(at:base, withIntermediateDirectories:true, attributes:[.posixPermissions:0o700])
            guard let resources = Bundle.main.resourceURL else { throw PharosService.Failure.workDirectory }
            let job = try PharosService(packet:packet, engineRoot:resources.appendingPathComponent("Engine", isDirectory:true),
                                        exporterDirectory:resources.appendingPathComponent("Exporter", isDirectory:true), privateBase:base)
            pefService = nil; service = job; working = true; errorMessage = nil; phase = "Preparing the request…"; elapsed = 0; startedAt = Date()
            timer?.invalidate(); timer = Timer.scheduledTimer(withTimeInterval:1, repeats:true) { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self, let start = self.startedAt else { return }; self.elapsed = Int(Date().timeIntervalSince(start))
                }
            }
            job.start(onActivity:{ message in DispatchQueue.main.async { if self.working { self.phase = message } } }, onFinish:{ result in
                DispatchQueue.main.async {
                    self.timer?.invalidate(); self.timer = nil; self.working = false
                    switch result {
                    case .success:
                        self.opening = true; self.phase = "Checking the return…"
                        DispatchQueue.global(qos:.userInitiated).async {
                            do {
                                guard let report = try PharosPublication.existing(packet:packet) else { throw PharosPublication.Invalid.changed }
                                DispatchQueue.main.async { self.opening = false; self.showReady(report, folder:packet.directory) }
                            } catch {
                                DispatchQueue.main.async { self.opening = false; self.phase = "Return could not be verified."; self.errorMessage = error.localizedDescription }
                            }
                        }
                    case .failure(let error): self.phase = "The return is not ready."; self.errorMessage = error.localizedDescription
                    }
                    if let reply = self.quitReply { self.quitReply = nil; reply() }
                }
            })
        } catch { errorMessage = error.localizedDescription; phase = "Pharos could not start." }
    }
    private func analysePEF() {
        guard let (input, architecture, address) = pefInput, !working, !opening, readyFolder == nil else { return }
        do {
            let support = try FileManager.default.url(for:.applicationSupportDirectory,in:.userDomainMask,appropriateFor:nil,create:true)
            let base = support.appendingPathComponent("Pharos/Manual Jobs",isDirectory:true)
            try FileManager.default.createDirectory(at:base,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
            guard let resources = Bundle.main.resourceURL else { throw PharosPEF.Invalid.engine }
            let job = PharosPEFService(); pefService = job; service = nil
            working = true; errorMessage = nil; phase = "Preparing the PEF file…"; elapsed = 0; startedAt = Date()
            timer?.invalidate(); timer = Timer.scheduledTimer(withTimeInterval:1,repeats:true) { [weak self] _ in
                DispatchQueue.main.async { guard let self, let start = self.startedAt else { return }; self.elapsed = Int(Date().timeIntervalSince(start)) }
            }
            job.start(data:input.executable,label:input.label,architecture:architecture,address:address,
                engineRoot:resources.appendingPathComponent("Engine"),exporterDirectory:resources.appendingPathComponent("Exporter"),base:base,
                onActivity:{ message in DispatchQueue.main.async { if self.working { self.phase = message } } },
                onFinish:{ result in DispatchQueue.main.async {
                    self.timer?.invalidate(); self.timer = nil; self.working = false
                    switch result {
                    case .success(let report):
                        self.readyFolder = report.folder; self.pefInput = nil; self.hasPendingPEF = false
                        self.outcomeSummary = "\(report.completed) of \(report.count) functions produced experimental C · import coverage unknown"
                        self.phase = "Ready for return"
                    case .failure(let error): self.phase = "PEF analysis is not ready."; self.errorMessage = error.localizedDescription
                    }
                    if let reply = self.quitReply { self.quitReply = nil; reply() }
                } })
        } catch { errorMessage = error.localizedDescription; phase = "Pharos could not start." }
    }
    func stop() { guard working else { return }; phase = "Stopping…"; if let pefService { pefService.stop() } else { service?.stop() } }
    func stopForQuit(_ reply: @escaping () -> Void) { guard working else { reply(); return }; quitReply = reply; stop() }
    func showReturn() { if let folder = readyFolder { NSWorkspace.shared.activateFileViewerSelecting([folder]) } }
    func showLogs() { if let url = pefService?.logURL ?? service?.logURL { NSWorkspace.shared.activateFileViewerSelecting([url]) } }
    var hasLogs: Bool { pefService?.logURL != nil || service?.logURL != nil }
    private func showReady(_ report: Data, folder: URL) {
        do {
            let parsed = try PharosContract.parseStrictObject(report)
            let rows = parsed["results"] as? [[String: Any]] ?? []
            let ordered = ["COMPLETED", "INCOMPLETE", "FAILED", "UNSUPPORTED", "CANCELLED", "NOT_RUN"]
            let counts = ordered.compactMap { status -> String? in
                let count = rows.filter { ($0["status"] as? String) == status }.count
                return count == 0 ? nil : "\(count) " + status.lowercased().replacingOccurrences(of:"_", with:" ")
            }
            outcomeSummary = counts.joined(separator:" · "); readyFolder = folder; phase = "Ready for return"
        } catch { phase = "Return could not be verified."; errorMessage = error.localizedDescription }
    }
}
