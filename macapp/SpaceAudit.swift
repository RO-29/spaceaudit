// SpaceAudit: a native window over the bundled spaceaudit CLI. It shows advice and copies commands; it never deletes.
import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct Finding: Codable, Identifiable, Hashable {
    let id: String
    let rule: String
    let category: String
    let title: String
    let paths: [String]
    let bytes: Int64
    let safety: String
    let confidence: String
    let modified: Date?
    let lastUsed: Date?
    let reasons: [String]
    let risks: [String]
    let blockers: [String]
    let verify: [String]
    let commands: [String]
    let alternate: [String]?
    let restore: String?
    let notes: [String]?
    let partial: Bool?
    let needsSudo: Bool?
    var sizeKey: Int64 { bytes }
    var levelRank: Int { ["safe": 0, "review": 1, "risky": 2][safety] ?? 3 }
    var actionable: Bool { safety != "keep" && !commands.isEmpty }
}

struct Part: Codable, Hashable { let name: String; let path: String?; let bytes: Int64; let explain: String?; let safety: String?; let partial: Bool?; let top: [String]? }
struct InvGroup: Codable, Hashable {
    let name: String; let note: String?; let bytes: Int64; let partsOrNil: [Part]?
    var parts: [Part] { partsOrNil ?? [] }
    enum CodingKeys: String, CodingKey { case name, note, bytes, partsOrNil = "parts" }
}
struct InvItem: Codable, Hashable, Identifiable { var id: String { name }; let name: String; let kind: String?; let installed: Bool?; let running: Bool?; let appBytes: Int64?; let bytes: Int64; let groups: [InvGroup]?; let parts: [Part]?; let notes: [String]? }
struct Inventory: Codable, Hashable {
    let key: String; let title: String; let intro: String; let bytes: Int64; let itemsOrNil: [InvItem]?
    var items: [InvItem] { itemsOrNil ?? [] }
    enum CodingKeys: String, CodingKey { case key, title, intro, bytes, itemsOrNil = "items" }
}

struct Volume: Codable { let mount: String; let total: Int64; let used: Int64; let available: Int64 }
struct Totals: Codable { let safe: Int64; let review: Int64; let risky: Int64; let keep: Int64 }
struct Fact: Codable, Hashable { let key: String; let value: String; let note: String? }
struct Report: Codable {
    let version: String
    let host: String
    let generatedAt: Date
    let durationSec: Double
    let volume: Volume
    let totals: Totals
    let findings: [Finding]
    let facts: [Fact]?
    let warnings: [String]?
    let inventories: [Inventory]?
}

func human(_ b: Int64) -> String { ByteCountFormatter.string(fromByteCount: b, countStyle: .binary) }

func color(_ s: String) -> Color {
    switch s {
    case "safe": return Color(red: 0.20, green: 0.66, blue: 0.47)
    case "review": return Color(red: 0.90, green: 0.60, blue: 0.20)
    case "risky": return Color(red: 0.86, green: 0.32, blue: 0.32)
    default: return Color(red: 0.42, green: 0.52, blue: 0.68)
    }
}

// Splits the stderr stream into whole lines. The read handler runs on one serial queue.
final class LineBuffer: @unchecked Sendable {
    private var pending = ""
    func add(_ d: Data) -> [String] {
        pending += String(decoding: d, as: UTF8.self)
        var out: [String] = []
        while let nl = pending.firstIndex(of: "\n") { out.append(String(pending[..<nl])); pending = String(pending[pending.index(after: nl)...]) }
        return out
    }
}

struct ScanEvent: Codable { let step: Int; let steps: Int; let title: String; let detail: String?; let files: Int64?; let bytes: Int64?; let found: Int; let foundBytes: Int64; let titles: [String]? }

struct RecheckItem: Codable, Identifiable { let id: String; let title: String; let safety: String; let category: String; let before: Int64; let now: Int64; let status: String; let note: String? }
struct RecheckReport: Codable { let checkedAt: Date; let baseScanAt: Date; let volumeBefore: Volume; let volumeNow: Volume; let freed: Int64; let items: [RecheckItem] }

@MainActor
final class Scanner: ObservableObject {
    @Published var report: Report?
    @Published var running = false
    @Published var progress = ""
    @Published var error: String?
    @Published var started = Date()
    @Published var event: ScanEvent?
    @Published var stepTitles: [Int: String] = [:]
    @Published var files: Int64 = 0
    @Published var bytesRead: Int64 = 0
    @Published var currentPath = ""
    @Published var quick = true
    @Published var recheck: RecheckReport?
    // Step durations of the last finished scan of the same kind, and when each step of this scan began.
    @Published var history: [Double]?
    @Published var stepStarts: [Int: Date] = [:]
    // Findings count when each step began, and files and bytes read per second, one sample a second.
    @Published var foundAtStep: [Int: Int] = [:]
    @Published var rate: [Double] = []
    @Published var byteRate: [Double] = []
    private var lastSample: (Date, Int64, Int64)?
    private var process: Process?
    private var cancelled = false

    var cli: URL {
        if let u = Bundle.main.url(forResource: "spaceaudit", withExtension: nil) { return u }
        return URL(fileURLWithPath: "/usr/local/bin/spaceaudit")
    }

    // A plain text log of every scan, so a scan that stops can be diagnosed.
    nonisolated static let logURL: URL = {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/SpaceAudit")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("scan.log")
    }()

    nonisolated static func log(_ line: String) {
        let text = "\(ISO8601DateFormatter().string(from: Date())) \(line)\n"
        if let h = try? FileHandle(forWritingTo: logURL) { h.seekToEndOfFile(); h.write(Data(text.utf8)); try? h.close() }
        else { try? Data(text.utf8).write(to: logURL) }
    }

    func cancel() { cancelled = true; process?.terminate() }

    // Reads scan.log for the last scan of this kind that finished, and returns how long each step took.
    nonisolated static func lastDurations(quick: Bool) -> [Double]? {
        guard let text = try? String(contentsOf: logURL, encoding: .utf8) else { return nil }
        let f = ISO8601DateFormatter()
        var starts: [Int: Date] = [:], steps = 0, inRun = false, best: [Double]?
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 1)
            guard parts.count == 2, let t = f.date(from: String(parts[0])) else { continue }
            let rest = parts[1]
            if rest.hasPrefix("scan start") { inRun = rest == "scan start quick=\(quick)"; starts = [:]; steps = 0; continue }
            guard inRun else { continue }
            if rest.hasPrefix("step ") {
                let nums = rest.dropFirst(5).prefix { $0 != " " }.split(separator: "/")
                guard nums.count == 2, let n = Int(nums[0]), let m = Int(nums[1]) else { continue }
                steps = m
                if !rest.contains(" Done found="), starts[n] == nil { starts[n] = t }
            } else if rest.hasPrefix("scan done"), steps > 0, (1...steps).allSatisfy({ starts[$0] != nil }) {
                best = (1...steps).map { i in (i < steps ? starts[i + 1]! : t).timeIntervalSince(starts[i]!) }
                inRun = false
            } else if rest.hasPrefix("scan") { inRun = false }
        }
        return best
    }

    func scan(quick: Bool) {
        running = true; error = nil; progress = "Starting the read-only scan"; started = Date()
        event = nil; stepTitles = [:]; files = 0; bytesRead = 0; currentPath = ""; self.quick = quick; cancelled = false; mode = "scan"
        history = Scanner.lastDurations(quick: quick); stepStarts = [:]; foundAtStep = [:]; rate = []; byteRate = []; lastSample = nil
        let exe = cli
        Scanner.log("scan start quick=\(quick)")
        let p = Process()
        p.executableURL = exe
        p.arguments = ["json", "-o", "-"] + (quick ? ["--quick"] : [])
        let out = Pipe(), err = Pipe()
        p.standardOutput = out; p.standardError = err
        process = p
        let buf = LineBuffer()
        err.fileHandleForReading.readabilityHandler = { h in
            for line in buf.add(h.availableData) {
                if line.hasPrefix("event: "), let ev = try? JSONDecoder().decode(ScanEvent.self, from: Data(line.dropFirst(7).utf8)) {
                    Task { @MainActor in self.apply(ev) }
                    if ev.files == nil { Scanner.log("step \(ev.step)/\(ev.steps) \(ev.title) found=\(ev.found)") }
                } else if line.hasPrefix("progress: ") {
                    let t = String(line.dropFirst(10)); Task { @MainActor in self.progress = t }
                }
            }
        }
        Task.detached {
            do { try p.run() } catch {
                await MainActor.run { self.error = "Cannot start \(exe.path): \(error.localizedDescription)"; self.running = false }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            err.fileHandleForReading.readabilityHandler = nil
            let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601withFractions
            let result = Result { try dec.decode(Report.self, from: data) }
            await MainActor.run {
                switch result {
                case .success(let r): self.report = r; Scanner.log("scan done findings=\(r.findings.count) seconds=\(Int(r.durationSec))")
                case .failure(let e):
                    if self.cancelled { Scanner.log("scan cancelled") } else { self.error = "The scan output could not be read: \(e)"; Scanner.log("scan failed: \(e)") }
                }
                self.running = false; self.process = nil
            }
        }
    }

    private func apply(_ ev: ScanEvent) {
        if let t = ev.titles { for (i, name) in t.enumerated() where stepTitles[i + 1] == nil { stepTitles[i + 1] = name } }
        if ev.files == nil { stepTitles[ev.step] = ev.title }
        if ev.files == nil, stepStarts[ev.step] == nil, ev.title != "Done" { stepStarts[ev.step] = Date(); foundAtStep[ev.step] = ev.found }
        if let f = ev.files {
            let now = Date(), b = ev.bytes ?? bytesRead
            if let (t0, f0, b0) = lastSample {
                let dt = now.timeIntervalSince(t0)
                if dt >= 1 {
                    rate = Array((rate + [max(0, Double(f - f0) / dt)]).suffix(90))
                    byteRate = Array((byteRate + [max(0, Double(b - b0) / dt)]).suffix(90))
                    lastSample = (now, f, b)
                }
            } else { lastSample = (now, f, b) }
        }
        if let f = ev.files { files = f }
        if let b = ev.bytes { bytesRead = b }
        if let d = ev.detail, !d.isEmpty { currentPath = d }
        event = ev
    }

    @Published var mode = "scan" // "scan" or "recheck": the progress screen shows the right steps

    // Measures again only the items of the last full scan, with progress per item. Cancel ends it.
    func runRecheck() {
        running = true; error = nil; progress = "Rechecking the items of the last full scan"; started = Date()
        event = nil; stepTitles = [:]; files = 0; bytesRead = 0; currentPath = ""; mode = "recheck"; cancelled = false
        let exe = cli
        Scanner.log("recheck start")
        let p = Process(); p.executableURL = exe; p.arguments = ["recheck", "--json"]
        let out = Pipe(), err = Pipe()
        p.standardOutput = out; p.standardError = err
        process = p
        let buf = LineBuffer()
        err.fileHandleForReading.readabilityHandler = { h in
            for line in buf.add(h.availableData) where line.hasPrefix("event: ") {
                if let ev = try? JSONDecoder().decode(ScanEvent.self, from: Data(line.dropFirst(7).utf8)) {
                    Task { @MainActor in self.event = ev; if let d = ev.detail { self.currentPath = d } }
                }
            }
        }
        Task.detached {
            do { try p.run() } catch {
                await MainActor.run { self.error = "Cannot start \(exe.path): \(error.localizedDescription)"; self.running = false; self.mode = "scan" }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
            err.fileHandleForReading.readabilityHandler = nil
            let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601withFractions
            let r = try? dec.decode(RecheckReport.self, from: data)
            await MainActor.run {
                self.running = false; self.process = nil; self.mode = "scan"
                if let r { self.recheck = r; Scanner.log("recheck done items=\(r.items.count) freed=\(r.freed)") }
                else if self.cancelled { Scanner.log("recheck cancelled") }
                else { self.error = "No full scan to compare against. Run a Full scan first." }
            }
        }
    }

    // The report that the 6-hour schedule keeps up to date.
    static let scheduledReport = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("spaceaudit-reports/spaceaudit-latest.html")

    // Runs the CLI to write a report file. The CLI refuses to overwrite a file it did not write.
    func export(_ kind: String, to url: URL, quick: Bool = false) {
        running = true; progress = "Writing the \(kind) report"; started = Date(); event = nil; stepTitles = [:]
        let exe = cli
        Task.detached {
            let p = Process()
            p.executableURL = exe
            p.arguments = [kind, "-o", url.path, "--no-open"] + (quick ? ["--quick"] : [])
            try? p.run(); p.waitUntilExit()
            await MainActor.run {
                self.running = false
                if kind == "html" { NSWorkspace.shared.open(url) } else { NSWorkspace.shared.activateFileViewerSelecting([url]) }
            }
        }
    }

    // A new file in the temporary folder, so the guard against overwrites never blocks it.
    func openHTML() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("spaceaudit-\(Int(Date().timeIntervalSince1970)).html")
        export("html", to: url)
    }
}

extension JSONDecoder.DateDecodingStrategy {
    static let iso8601withFractions = custom { d in
        let s = try d.singleValueContainer().decode(String.self)
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let v = f.date(from: s) { return v }
        f.formatOptions = [.withInternetDateTime]
        if let v = f.date(from: s) { return v }
        return Date(timeIntervalSince1970: 0)
    }
}

// The plan runs only verify lines. Cleanup commands stay comments until the user edits them.
func planText(_ fs: [Finding]) -> String {
    var s = "#!/bin/sh\n# spaceaudit plan: \(fs.count) items, \(human(fs.reduce(0) { $0 + $1.bytes })).\n"
    s += "# Running this file runs only the verify commands. Uncomment a cleanup command only after you check it.\n"
    for f in fs {
        s += "\n# --- [\(f.safety)] \(f.title) (\(human(f.bytes)))\n"
        f.blockers.forEach { s += "# BLOCKER: \($0)\n" }
        f.risks.forEach { s += "# risk: \($0)\n" }
        s += "echo '== \(f.title.replacingOccurrences(of: "'", with: ""))'\n"
        f.verify.forEach { s += "\($0)\n" }
        f.commands.forEach { s += "# \($0.replacingOccurrences(of: "\n", with: "\n# "))\n" }
        if let r = f.restore, !r.isEmpty { s += "# restore: \(r)\n" }
    }
    return s
}

func copy(_ lines: [String]) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
}

struct ContentView: View {
    @StateObject var scanner = Scanner()
    @State var level = "overview"
    @State var category: String?
    @State var search = ""
    @State var selection = Set<Finding.ID>()
    @State var order = [KeyPathComparator(\Finding.levelRank), KeyPathComparator(\Finding.sizeKey, order: .reverse)]

    var filtered: [Finding] {
        (scanner.report?.findings ?? []).filter { f in
            (level == "all" || level == "overview" || f.safety == level) && (category == nil || f.category == category) &&
            (search.isEmpty || (f.title + " " + f.paths.joined(separator: " ")).localizedCaseInsensitiveContains(search))
        }.sorted(using: order)
    }
    var maxBytes: Int64 { (scanner.report?.findings ?? []).filter { level == "all" || level == "overview" || $0.safety == level }.map(\.bytes).max() ?? 1 }
    var chosen: [Finding] { (scanner.report?.findings ?? []).filter { selection.contains($0.id) } }
    var partialCount: Int { (scanner.report?.findings ?? []).filter { $0.partial == true }.count }
    var noFullDisk: Bool { scanner.report?.facts?.first(where: { $0.key == "full disk access" })?.value == "no" }

    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { level }, set: { level = $0 ?? "overview"; category = nil })) {
                Section("Report") {
                    Label("Overview", systemImage: "chart.pie").tag("overview")
                }
                Section("Level") {
                    ForEach(["all", "safe", "review", "risky", "keep"], id: \.self) { l in
                        HStack {
                            Circle().fill(l == "all" ? Color.secondary : color(l)).frame(width: 8, height: 8)
                            Text(l.capitalized)
                            Spacer()
                            Text("\((scanner.report?.findings ?? []).filter { l == "all" || $0.safety == l }.count)").foregroundStyle(.secondary)
                        }.tag(l)
                    }
                }
                if let invs = scanner.report?.inventories, !invs.isEmpty {
                    Section("Inventory") {
                        ForEach(invs, id: \.key) { v in
                            HStack {
                                Image(systemName: ["browsers": "globe", "ai": "sparkles", "languages": "chevron.left.forwardslash.chevron.right", "downloads": "arrow.down.circle"][v.key] ?? "square.grid.2x2")
                                Text(v.title).lineLimit(1)
                                Spacer()
                                Text(human(v.bytes)).foregroundStyle(.secondary).font(.caption.monospacedDigit())
                            }.tag("inv:" + v.key)
                        }
                    }
                }
                if let facts = scanner.report?.facts, !facts.isEmpty {
                    Section("Facts") {
                        ForEach(facts, id: \.self) { f in
                            VStack(alignment: .leading) { Text(f.key).font(.caption).foregroundStyle(.secondary); Text(f.value).font(.callout) }
                                .help(f.note ?? "")
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 210)
        } content: {
            if level.hasPrefix("inv:"), let v = scanner.report?.inventories?.first(where: { "inv:" + $0.key == level }) {
                InventoryView(inv: v)
            } else if level == "overview" {
                if let r = scanner.report {
                    OverviewView(r: r, pick: { cat, lvl in level = lvl; category = cat; selection = [] },
                                 open: { f in level = "all"; category = nil; selection = [f.id] })
                        .navigationSplitViewColumnWidth(min: 520, ideal: 680)
                } else {
                    Text(scanner.running ? "Scanning…" : "No scan yet. Press Quick scan or Full scan.").foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else {
            VStack(spacing: 0) {
                header
                if noFullDisk {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "hand.raised.fill").foregroundStyle(.blue)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Desktop, Documents, Downloads and other apps' data were not scanned").font(.callout.bold())
                            Text("SpaceAudit skips them so that macOS does not ask you for permission on every scan. To include them, add SpaceAudit (and, for scheduled scans, its scanner) to Full Disk Access once. The grant stays across updates.").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 6) {
                            Button("Open Full Disk Access") { NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!) }
                            Button("Show scanner in Finder") { NSWorkspace.shared.activateFileViewerSelecting([scanner.cli]) }.font(.caption)
                        }
                    }.padding(10).background(Color.blue.opacity(0.10)).padding(.horizontal, 12).padding(.bottom, 8)
                } else if partialCount > 0 {
                    HStack {
                        Image(systemName: "lock.shield").foregroundStyle(.orange)
                        Text("macOS hid some folders from \(partialCount) findings, so their sizes are too small. Give SpaceAudit Full Disk Access, then scan again.").font(.callout)
                        Spacer()
                        Button("Open Settings") { NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!) }
                    }.padding(10).background(Color.orange.opacity(0.12)).padding(.horizontal, 12).padding(.bottom, 8)
                }
                Table(filtered, selection: $selection, sortOrder: $order) {
                    TableColumn("Level", value: \.levelRank) { f in
                        HStack(spacing: 6) { Circle().fill(color(f.safety)).frame(width: 7, height: 7); Text(f.safety.capitalized) }
                    }.width(76)
                    TableColumn("Size", value: \.sizeKey) { f in
                        HStack(spacing: 8) {
                            Text(human(f.bytes)).monospacedDigit().frame(width: 66, alignment: .trailing)
                            GeometryReader { g in
                                Capsule().fill(color(f.safety).opacity(0.5))
                                    .frame(width: max(2, g.size.width * Double(f.bytes) / Double(max(1, maxBytes))), height: 4)
                                    .frame(maxHeight: .infinity)
                            }
                        }
                    }.width(160)
                    TableColumn("Recommendation", value: \.title) { f in
                        HStack {
                            if !f.blockers.isEmpty { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red).help(f.blockers[0]) }
                            if f.needsSudo == true { Image(systemName: "lock.fill").foregroundStyle(.secondary).help("Needs sudo") }
                            Text(f.title).lineLimit(1)
                        }
                    }
                    TableColumn("Category", value: \.category) { f in Text(f.category).foregroundStyle(.secondary) }.width(150)
                }
                if !selection.isEmpty { planBar }
            }
            .searchable(text: $search, prompt: "Search title or path")
            .navigationSplitViewColumnWidth(min: 460, ideal: 620)
            }
        } detail: {
            if selection.count == 1, let id = selection.first, let f = scanner.report?.findings.first(where: { $0.id == id }) {
                DetailView(f: f)
            } else if selection.count > 1 {
                VStack(spacing: 10) {
                    Image(systemName: "checklist").font(.system(size: 44)).foregroundStyle(.secondary)
                    Text("\(selection.count) items · \(human(chosen.reduce(0) { $0 + $1.bytes }))").font(.title3.bold())
                    Text("Use the plan bar to copy or save a plan. A plan runs only the verify commands.").foregroundStyle(.secondary).multilineTextAlignment(.center)
                }.padding()
            } else if level.hasPrefix("inv:") {
                VStack(spacing: 10) {
                    Image(systemName: "list.bullet.indent").font(.system(size: 44)).foregroundStyle(.secondary)
                    Text("Open an item to see its folders").font(.title3)
                    Text("Each part says what it holds and how safe it is to clear. The commands are in the recommendations (Level in the sidebar).").foregroundStyle(.secondary).multilineTextAlignment(.center)
                }.padding()
            } else {
                VStack(spacing: 10) {
                    Image(systemName: "internaldrive").font(.system(size: 44)).foregroundStyle(.secondary)
                    Text("Select a recommendation").font(.title3)
                    Text("SpaceAudit never deletes anything. Verify each path and command yourself.").foregroundStyle(.secondary).multilineTextAlignment(.center)
                }.padding()
            }
        }
        .toolbarRole(.editor)
        .toolbar {
            ToolbarItemGroup {
                Button { scanner.scan(quick: false) } label: { Label("Full scan", systemImage: "arrow.clockwise").labelStyle(.titleAndIcon) }
                    .help("Scan everything, including project folders, worktrees and duplicates (some minutes)").disabled(scanner.running)
                Button { scanner.scan(quick: true) } label: { Label("Quick scan", systemImage: "hare").labelStyle(.titleAndIcon) }
                    .help("Scan known caches and apps only (under a minute)").disabled(scanner.running)
                Button { scanner.openHTML() } label: { Label("HTML report", systemImage: "safari").labelStyle(.titleAndIcon) }
                    .help("Write a full HTML report and open it in the browser").disabled(scanner.running)
                Button { scanner.runRecheck() } label: { Label("Recheck", systemImage: "checkmark.arrow.trianglehead.counterclockwise") .labelStyle(.titleAndIcon) }
                    .help("Measure again only the items of the last full scan, to see what your cleanup freed").disabled(scanner.running)
                Menu {
                    Button("Open scheduled report (every 6 hours)") {
                        if FileManager.default.fileExists(atPath: Scanner.scheduledReport.path) { NSWorkspace.shared.open(Scanner.scheduledReport) }
                        else { scanner.error = "No scheduled report yet. Install the schedule with scripts/schedule.sh install 6." }
                    }
                    Divider()
                    Button("Save HTML report…") { save("html", "spaceaudit-report.html") }
                    Button("Save Markdown report…") { save("md", "spaceaudit-report.md") }
                    Button("Save review script…") { save("script", "spaceaudit-review.sh") }
                } label: { Label("Export", systemImage: "square.and.arrow.up").labelStyle(.titleAndIcon) }.disabled(scanner.running)
            }
        }
        .overlay {
            if scanner.running {
                ZStack {
                    Rectangle().fill(.ultraThinMaterial).ignoresSafeArea()
                    Color.black.opacity(0.06).ignoresSafeArea()
                    ScanView(scanner: scanner)
                }.transition(.opacity)
            }
        }
        .sheet(isPresented: Binding(get: { scanner.recheck != nil }, set: { if !$0 { scanner.recheck = nil } })) {
            if let r = scanner.recheck { RecheckView(r: r) { scanner.recheck = nil } }
        }
        .alert("Scan failed", isPresented: Binding(get: { scanner.error != nil }, set: { if !$0 { scanner.error = nil } })) {
            Button("OK") {}
        } message: { Text(scanner.error ?? "") }
        .onAppear {
            let args = CommandLine.arguments
            if let i = args.firstIndex(of: "--show"), i + 1 < args.count { level = args[i + 1] }
            if args.contains("--autorecheck") { scanner.runRecheck() }
            else if scanner.report == nil { scanner.scan(quick: !args.contains("--autoscan-full")) }
        }
    }

    var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let r = scanner.report {
                let v = r.volume, t = r.totals
                HStack(alignment: .firstTextBaseline) {
                    Text("\(human(v.available)) free").font(.title2.bold())
                    Text("of \(human(v.total))").foregroundStyle(.secondary)
                    Text("· scanned \(r.generatedAt.formatted(.relative(presentation: .named)))").foregroundStyle(.secondary).font(.caption)
                    Spacer()
                    Text("safe \(human(t.safe))").foregroundStyle(color("safe"))
                    Text("review \(human(t.review))").foregroundStyle(color("review"))
                    Text("risky \(human(t.risky))").foregroundStyle(color("risky"))
                }.font(.callout.monospacedDigit())
                GeometryReader { g in
                    let total = Double(max(1, v.used + v.available))
                    let parts: [(Int64, Color)] = [(max(0, v.used - t.safe - t.review - t.risky), Color.primary.opacity(0.22)), (t.risky, color("risky")), (t.review, color("review")), (t.safe, color("safe")), (v.available, Color.primary.opacity(0.06))]
                    HStack(spacing: 2) { ForEach(0..<parts.count, id: \.self) { i in RoundedRectangle(cornerRadius: 2).fill(parts[i].1).frame(width: max(0, g.size.width * Double(parts[i].0) / total - 2)) } }
                }.frame(height: 8)
            } else {
                Text(scanner.running ? "Scanning…" : "No scan yet. Press Quick scan or Full scan.").foregroundStyle(.secondary)
            }
            if let c = category {
                HStack(spacing: 6) {
                    Text("Category: \(c)").font(.caption.weight(.medium))
                    Button { category = nil } label: { Image(systemName: "xmark.circle.fill") }.buttonStyle(.plain).foregroundStyle(.secondary)
                }.padding(.horizontal, 10).padding(.vertical, 4).background(Color.accentColor.opacity(0.12), in: Capsule())
            }
        }.padding(12)
    }

    var planBar: some View {
        HStack {
            Text("\(chosen.count) selected · \(human(chosen.reduce(0) { $0 + $1.bytes }))").bold()
            if chosen.contains(where: { !$0.blockers.isEmpty }) { Text("some are blocked").foregroundStyle(.red).font(.caption) }
            Spacer()
            Button("Copy verify") { copy(chosen.flatMap(\.verify)) }
            Button("Copy commands") { copy(chosen.filter(\.actionable).flatMap(\.commands)) }
            Button("Save plan…") {
                let panel = NSSavePanel(); panel.nameFieldStringValue = "spaceaudit-plan.sh"
                if panel.runModal() == .OK, let url = panel.url {
                    // A user-chosen new file; the save panel already asked before replacing one.
                    try? planText(chosen.filter(\.actionable)).data(using: .utf8)?.write(to: url)
                    NSWorkspace.shared.activateFileViewerSelecting([url])
                }
            }.buttonStyle(.borderedProminent)
            Button("Clear") { selection.removeAll() }
        }.padding(10).background(.bar)
    }

    func save(_ kind: String, _ name: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        if panel.runModal() == .OK, let url = panel.url { scanner.export(kind, to: url) }
    }
}

struct DetailView: View {
    let f: Finding
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text(f.safety.uppercased()).font(.caption.bold()).padding(.horizontal, 8).padding(.vertical, 3)
                        .background(color(f.safety).opacity(0.15), in: RoundedRectangle(cornerRadius: 6)).foregroundStyle(color(f.safety))
                    Text(human(f.bytes)).font(.system(.title, design: .rounded).weight(.semibold)).monospacedDigit()
                    Spacer()
                    Text("confidence \(f.confidence)").font(.caption).foregroundStyle(.secondary)
                }
                Text(f.title).font(.title2.bold()).textSelection(.enabled)
                if !f.paths.isEmpty {
                    section("Paths") {
                        ForEach(f.paths.prefix(10), id: \.self) { p in Text(p).font(.system(.callout, design: .monospaced)).textSelection(.enabled) }
                        Button("Reveal in Finder") { NSWorkspace.shared.activateFileViewerSelecting(f.paths.prefix(10).map { URL(fileURLWithPath: $0) }) }
                    }
                }
                if !f.blockers.isEmpty { bullets("Blockers", f.blockers, .red) }
                bullets("Why", f.reasons, .primary)
                if !f.risks.isEmpty { bullets("Risks", f.risks, .orange) }
                codeBlock("1. Verify first", f.verify)
                codeBlock("2. Command (run only after you verify)", f.commands)
                if let a = f.alternate, !a.isEmpty { codeBlock("Undo-friendly alternative", a) }
                if let r = f.restore, !r.isEmpty { section("How to get it back") { Text(r).textSelection(.enabled) } }
                if let n = f.notes, !n.isEmpty { bullets("Notes", n, .secondary) }
                Text("SpaceAudit did not run any of these commands. Read them, verify the paths yourself, then run them in Terminal if you choose.")
                    .font(.footnote).foregroundStyle(.secondary)
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    func section<C: View>(_ t: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 6) { Text(t).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary); c() }
    }
    func bullets(_ t: String, _ xs: [String], _ c: Color) -> some View {
        section(t) { ForEach(xs, id: \.self) { x in HStack(alignment: .top) { Text("•"); Text(x).foregroundStyle(c).textSelection(.enabled) } } }
    }
    func codeBlock(_ t: String, _ lines: [String]) -> some View {
        section(t) {
            if lines.isEmpty { Text("None").foregroundStyle(.secondary) } else {
                HStack(alignment: .top) {
                    Text(lines.prefix(20).joined(separator: "\n")).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button { copy(lines) } label: { Image(systemName: "doc.on.doc") }.buttonStyle(.borderless).help("Copy")
                }.padding(12).background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.07), lineWidth: 1))
            }
        }
    }
}

func clock(_ s: Double) -> String { let i = max(0, Int(s)); return i >= 3600 ? String(format: "%d:%02d:%02d", i / 3600, i / 60 % 60, i % 60) : String(format: "%d:%02d", i / 60, i % 60) }

// A thin line chart of the newest samples.
struct Sparkline: View {
    let values: [Double]
    var body: some View {
        Canvas { g, size in
            guard values.count > 1, let top = values.max(), top > 0 else { return }
            let dx = size.width / CGFloat(values.count - 1)
            var line = Path()
            for (i, v) in values.enumerated() {
                let p = CGPoint(x: CGFloat(i) * dx, y: size.height * (1 - CGFloat(v / top) * 0.9))
                if i == 0 { line.move(to: p) } else { line.addLine(to: p) }
            }
            var area = line
            area.addLine(to: CGPoint(x: size.width, y: size.height)); area.addLine(to: CGPoint(x: 0, y: size.height)); area.closeSubpath()
            g.fill(area, with: .linearGradient(Gradient(colors: [Color.accentColor.opacity(0.14), .clear]), startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
            g.stroke(line, with: .color(.accentColor), lineWidth: 1.2)
        }
    }
}

// One thin ring for the progress, with a faint arc that turns slowly to show the scan is alive.
struct ProgressRing: View {
    let progress: (Date) -> Double
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30, paused: still)) { ctx in
            let f = max(0.002, min(1, progress(ctx.date)))
            let turn = ctx.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 4) / 4 * 360
            ZStack {
                Circle().stroke(Color.primary.opacity(0.07), lineWidth: 4)
                Circle().trim(from: 0, to: f).stroke(Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round)).rotationEffect(.degrees(-90))
                Circle().trim(from: 0, to: 0.18).stroke(Color.primary.opacity(0.12), style: StrokeStyle(lineWidth: 1, lineCap: .round))
                    .padding(12).rotationEffect(.degrees(turn))
            }
        }
    }
}

struct Metric: View {
    let label: String
    let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.body, design: .rounded).weight(.medium)).monospacedDigit()
                .contentTransition(.numericText()).lineLimit(1)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

// The scan screen: progress ring, live figures, and every step with its time and findings.
struct ScanView: View {
    @ObservedObject var scanner: Scanner
    @State private var shown = false

    var recheck: Bool { scanner.mode == "recheck" }
    var steps: Int { scanner.event?.steps ?? (scanner.quick ? 7 : 10) }
    var current: Int { scanner.event?.step ?? 0 }
    var isDone: Bool { scanner.event?.title == "Done" }
    var stepFraction: Double { steps == 0 ? 0 : Double(recheck ? current : max(0, current - 1)) / Double(steps) }
    var history: [Double]? { recheck ? nil : scanner.history.flatMap { $0.count == steps ? $0 : nil } }

    // Time-weighted progress from the last finished scan; without one, the share of steps done.
    func fraction(at now: Date) -> Double {
        guard let h = history, current >= 1, let start = scanner.stepStarts[current] else { return stepFraction }
        let total = h.reduce(0, +)
        guard total > 0 else { return stepFraction }
        if isDone { return 1 }
        let inStep = min(now.timeIntervalSince(start), h[current - 1] * 0.95)
        return min(0.99, (h.prefix(current - 1).reduce(0, +) + inStep) / total)
    }

    func timeLeft(at now: Date) -> String {
        guard let h = history else { return recheck ? "" : "Estimating" }
        let left = max(0, h.reduce(0, +) * (1 - fraction(at: now)))
        return left < 60 ? "Under a minute left" : "About \(Int((left / 60).rounded())) min left"
    }

    func found(in i: Int) -> Int? {
        guard let a = scanner.foundAtStep[i] else { return nil }
        if let b = scanner.foundAtStep[i + 1] { return b - a }
        return i == current ? (scanner.event?.found ?? a) - a : nil
    }

    func duration(of i: Int, _ now: Date) -> String {
        guard let s = scanner.stepStarts[i] else { return history.map { "~" + clock($0[i - 1]) } ?? "" }
        if let e = scanner.stepStarts[i + 1] { return clock(e.timeIntervalSince(s)) }
        return clock(now.timeIntervalSince(s))
    }

    func stepProgress(_ i: Int, _ now: Date) -> Double {
        guard let h = history, let s = scanner.stepStarts[i], h[i - 1] > 0 else { return 0 }
        return min(1, now.timeIntervalSince(s) / h[i - 1])
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in content(ctx.date) }
            .padding(28).frame(width: 600)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.primary.opacity(0.08), lineWidth: 1))
            .shadow(color: .black.opacity(0.18), radius: 30, y: 12)
            .scaleEffect(shown ? 1 : 0.97).opacity(shown ? 1 : 0)
            .onAppear { withAnimation(.easeOut(duration: 0.25)) { shown = true } }
            .animation(.easeInOut(duration: 0.25), value: current)
    }

    func content(_ now: Date) -> some View {
        VStack(alignment: .leading, spacing: 22) {
            HStack(spacing: 26) {
                ZStack {
                    ProgressRing(progress: { fraction(at: $0) })
                    VStack(spacing: 2) {
                        Text(recheck ? "\(current)/\(steps)" : "\(Int(fraction(at: now) * 100))%")
                            .font(.system(size: recheck ? 30 : 40, weight: .light, design: .rounded)).monospacedDigit()
                            .contentTransition(.numericText())
                        Text(recheck ? "items" : timeLeft(at: now)).font(.caption2).foregroundStyle(.secondary)
                    }
                }.frame(width: 136, height: 136)
                VStack(alignment: .leading, spacing: 6) {
                    Text(recheck ? "Rechecking the last full scan" : (scanner.quick ? "Quick scan" : "Full scan")).font(.title2.weight(.semibold))
                    Text(recheck ? "Each item is measured again; the largest go first." : (scanner.stepTitles[current] ?? scanner.progress))
                        .foregroundStyle(.secondary)
                    Text(scanner.currentPath.isEmpty ? " " : scanner.currentPath).font(.caption.monospaced()).foregroundStyle(.tertiary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
            HStack(spacing: 0) {
                Metric(label: "Elapsed", value: clock(now.timeIntervalSince(scanner.started)))
                Metric(label: recheck ? "Checked" : "Findings", value: recheck ? "\(current)" : "\(scanner.event?.found ?? 0)")
                Metric(label: recheck ? "Freed" : "Reclaimable", value: human(scanner.event?.foundBytes ?? 0))
                Metric(label: "Files read", value: scanner.files.formatted())
                Metric(label: "Read rate", value: scanner.rate.last.map { "\(Int($0).formatted())/s" } ?? "–")
            }
            .padding(14).background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 10))
            if scanner.rate.count > 1 {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Files per second").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        if let mb = scanner.byteRate.last { Text(human(Int64(mb)) + "/s").font(.caption.monospacedDigit()).foregroundStyle(.secondary) }
                    }
                    Sparkline(values: scanner.rate).frame(height: 30)
                }
            }
            if recheck {
                ProgressView(value: Double(current), total: Double(max(steps, 1)))
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(1...max(steps, 1), id: \.self) { i in stepRow(i, now) }
                }
            }
            HStack {
                Text("Read-only. SpaceAudit changes nothing.").font(.caption).foregroundStyle(.tertiary)
                Spacer()
                Button("Cancel", role: .cancel) { scanner.cancel() }.keyboardShortcut(.cancelAction)
            }
        }
    }

    func stepRow(_ i: Int, _ now: Date) -> some View {
        let isCurrent = i == current && !isDone
        let complete = i < current || isDone
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 10) {
                ZStack {
                    if complete { Circle().fill(Color.accentColor).frame(width: 7, height: 7) }
                    else if isCurrent { Circle().stroke(Color.accentColor, lineWidth: 1.5).frame(width: 9, height: 9) }
                    else { Circle().stroke(Color.primary.opacity(0.2), lineWidth: 1).frame(width: 7, height: 7) }
                }.frame(width: 12)
                Text(scanner.stepTitles[i] ?? "…").font(.callout.weight(isCurrent ? .semibold : .regular))
                    .foregroundStyle(complete || isCurrent ? .primary : .secondary).lineLimit(1)
                Spacer()
                if let n = found(in: i), n > 0 { Text("+\(n)").font(.caption.monospacedDigit()).foregroundStyle(.secondary) }
                Text(duration(of: i, now)).font(.caption.monospacedDigit()).foregroundStyle(.tertiary).frame(width: 52, alignment: .trailing)
            }
            if isCurrent, history != nil {
                GeometryReader { g in
                    Capsule().fill(Color.accentColor.opacity(0.6)).frame(width: g.size.width * stepProgress(i, now), height: 2)
                        .animation(.linear(duration: 1), value: stepProgress(i, now))
                }.frame(height: 2).padding(.leading, 22)
            }
        }.padding(.vertical, 4)
    }
}

// Lays out values (largest first) as rectangles whose areas match, keeping each close to a square.
func squarify(_ values: [Double], in rect: CGRect) -> [CGRect] {
    var out = [CGRect](repeating: .zero, count: values.count)
    let total = values.reduce(0, +)
    guard total > 0, rect.width > 0, rect.height > 0 else { return out }
    let areas = values.map { $0 * Double(rect.width * rect.height) / total }
    var r = rect, i = 0
    while i < areas.count {
        let side = Double(min(r.width, r.height))
        func worst(_ row: [Double]) -> Double {
            let s = row.reduce(0, +), mx = row.max() ?? 0, mn = max(row.min() ?? 1, 0.0001)
            return max(side * side * mx / (s * s), s * s / (side * side * mn))
        }
        var row = [areas[i]], j = i + 1
        while j < areas.count, worst(row + [areas[j]]) <= worst(row) { row.append(areas[j]); j += 1 }
        let s = row.reduce(0, +)
        if r.width >= r.height {
            let w = CGFloat(s / Double(r.height)); var y = r.minY
            for (k, a) in row.enumerated() { let h = CGFloat(a) / w; out[i + k] = CGRect(x: r.minX, y: y, width: w, height: h); y += h }
            r = CGRect(x: r.minX + w, y: r.minY, width: max(0, r.width - w), height: r.height)
        } else {
            let h = CGFloat(s / Double(r.width)); var x = r.minX
            for (k, a) in row.enumerated() { let w = CGFloat(a) / h; out[i + k] = CGRect(x: x, y: r.minY, width: w, height: h); x += w }
            r = CGRect(x: r.minX, y: r.minY + h, width: r.width, height: max(0, r.height - h))
        }
        i = j
    }
    return out
}

struct CategoryBlock: Identifiable { let id: String; let bytes: Int64; let count: Int; let level: String }

struct TreemapTile: View {
    let block: CategoryBlock
    let size: CGSize
    let pick: () -> Void
    @State private var hover = false
    var body: some View {
        let tint = color(block.level)
        ZStack(alignment: .topLeading) {
            RoundedRectangle(cornerRadius: 6).fill(tint.opacity(hover ? 0.30 : 0.18))
            RoundedRectangle(cornerRadius: 6).stroke(tint.opacity(hover ? 0.7 : 0.3), lineWidth: 1)
            if size.width > 70 && size.height > 34 {
                VStack(alignment: .leading, spacing: 1) {
                    Text(block.id).font(.caption.weight(.semibold)).lineLimit(1)
                    Text(human(block.bytes)).font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                    if size.height > 62 { Text("\(block.count) items").font(.caption2).foregroundStyle(.tertiary) }
                }.padding(7)
            }
        }
        .frame(width: max(0, size.width), height: max(0, size.height))
        .contentShape(Rectangle())
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .onTapGesture(perform: pick)
        .help("\(block.id): \(human(block.bytes)), \(block.count) items")
    }
}

// The first page after a scan: disk use, what can be freed, a map of the findings by category, the largest safe items.
struct OverviewView: View {
    let r: Report
    let pick: (String?, String) -> Void
    let open: (Finding) -> Void

    var reclaim: Int64 { r.totals.safe + r.totals.review + r.totals.risky }
    var blocks: [CategoryBlock] {
        let groups = Dictionary(grouping: r.findings.filter { $0.safety != "keep" && $0.bytes > 0 }, by: \.category)
        var out = groups.map { cat, fs -> CategoryBlock in
            var by: [String: Int64] = [:]
            for f in fs { by[f.safety, default: 0] += f.bytes }
            return CategoryBlock(id: cat, bytes: fs.reduce(0) { $0 + $1.bytes }, count: fs.count, level: by.max { $0.value < $1.value }?.key ?? "review")
        }.sorted { $0.bytes > $1.bytes }
        if out.count > 14 {
            let rest = out[14...]
            out = Array(out.prefix(14)) + [CategoryBlock(id: "Other", bytes: rest.reduce(0) { $0 + $1.bytes }, count: rest.reduce(0) { $0 + $1.count }, level: "review")]
        }
        return out
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 26) {
                hero
                card("Where the space can be freed", "Findings by category, sized by bytes. Click a tile to list its items.") {
                    GeometryReader { g in
                        let bs = blocks
                        let rects = squarify(bs.map { Double($0.bytes) }, in: CGRect(origin: .zero, size: g.size))
                        ZStack(alignment: .topLeading) {
                            ForEach(Array(bs.enumerated()), id: \.element.id) { k, b in
                                let rc = rects[k].insetBy(dx: 2, dy: 2)
                                TreemapTile(block: b, size: rc.size) { pick(b.id == "Other" ? nil : b.id, "all") }
                                    .position(x: rc.midX, y: rc.midY)
                            }
                        }
                    }.frame(height: 280)
                }
                HStack(alignment: .top, spacing: 18) {
                    card("Largest safe items", "Their tools rebuild them when needed.") { wins }
                    card("By level", "Click a level to list its items.") { levels }
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    var hero: some View {
        let v = r.volume, t = r.totals
        let other = max(0, v.used - reclaim)
        let total = Double(max(1, v.used + v.available))
        let parts: [(String, Int64, Color)] = [("Other used", other, Color.primary.opacity(0.22)), ("Risky", t.risky, color("risky")),
                                               ("Review", t.review, color("review")), ("Safe", t.safe, color("safe")), ("Free", v.available, Color.primary.opacity(0.06))]
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 30) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Free now").font(.subheadline).foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(human(v.available)).font(.system(size: 34, weight: .semibold, design: .rounded)).monospacedDigit()
                        Text("of \(human(v.total))").foregroundStyle(.secondary)
                    }
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text("Can be freed").font(.subheadline).foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(human(reclaim)).font(.system(size: 34, weight: .semibold, design: .rounded)).monospacedDigit()
                        Text("\(human(t.safe)) of it safe").foregroundStyle(color("safe"))
                    }
                }
                Spacer()
            }
            GeometryReader { g in
                HStack(spacing: 2) {
                    ForEach(0..<parts.count, id: \.self) { i in
                        RoundedRectangle(cornerRadius: 3).fill(parts[i].2).frame(width: max(0, g.size.width * Double(parts[i].1) / total - 2))
                    }
                }
            }.frame(height: 14)
            HStack(spacing: 16) {
                ForEach(0..<parts.count, id: \.self) { i in
                    HStack(spacing: 5) {
                        RoundedRectangle(cornerRadius: 2).fill(parts[i].2).frame(width: 9, height: 9)
                        Text(parts[i].0).foregroundStyle(.secondary)
                        Text(human(parts[i].1)).monospacedDigit()
                    }
                }
                Spacer()
            }.font(.caption)
            Text("Scanned \(r.generatedAt.formatted(.relative(presentation: .named))) · took \(clock(r.durationSec)) · \(r.findings.count) findings on \(r.host)")
                .font(.caption).foregroundStyle(.tertiary)
        }
    }

    var wins: some View {
        let top = r.findings.filter { $0.safety == "safe" }.sorted { $0.bytes > $1.bytes }.prefix(6)
        let mx = Double(max(1, top.first?.bytes ?? 1))
        return VStack(alignment: .leading, spacing: 10) {
            if top.isEmpty { Text("No safe items in this scan.").foregroundStyle(.secondary) }
            ForEach(Array(top)) { f in
                Button { open(f) } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(f.title).lineLimit(1)
                            Spacer()
                            Text(human(f.bytes)).monospacedDigit().foregroundStyle(.secondary)
                        }.font(.callout)
                        GeometryReader { g in Capsule().fill(color("safe").opacity(0.55)).frame(width: max(3, g.size.width * Double(f.bytes) / mx)) }.frame(height: 3)
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }

    var levels: some View {
        let rows: [(String, String)] = [("safe", "Rebuilt by its tool when needed"), ("review", "Check it before you clear it"),
                                        ("risky", "May hold data you need"), ("keep", "Listed for information only")]
        return VStack(alignment: .leading, spacing: 12) {
            ForEach(rows, id: \.0) { lvl, note in
                let fs = r.findings.filter { $0.safety == lvl }
                Button { pick(nil, lvl) } label: {
                    HStack(alignment: .top, spacing: 10) {
                        Circle().fill(color(lvl)).frame(width: 8, height: 8).padding(.top, 5)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(lvl.capitalized).font(.callout.weight(.medium))
                            Text(note).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 1) {
                            Text(human(fs.reduce(0) { $0 + $1.bytes })).font(.callout).monospacedDigit()
                            Text("\(fs.count) items").font(.caption).foregroundStyle(.secondary)
                        }
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }

    func card<C: View>(_ title: String, _ sub: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(sub).font(.caption).foregroundStyle(.secondary)
            }
            c()
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.07), lineWidth: 1))
    }
}

// The space map of one area: every item, its profiles and parts, with what each part holds.
struct InventoryView: View {
    let inv: Inventory
    func tint(_ s: String?) -> Color { ["safe": .green, "review": .orange, "risky": .red, "keep": .blue][s ?? ""] ?? .gray }
    func partRow(_ p: Part) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Circle().fill(tint(p.safety)).frame(width: 8, height: 8)
                Text(p.name).lineLimit(1)
                if p.partial == true { Text("partial").font(.caption2).foregroundStyle(.orange) }
                Spacer()
                Text(human(p.bytes)).monospacedDigit().bold()
            }
            if let ex = p.explain, !ex.isEmpty { Text(ex).font(.caption).foregroundStyle(.secondary).padding(.leading, 16) }
            ForEach(p.top ?? [], id: \.self) { t in Text("· " + t).font(.caption.monospaced()).foregroundStyle(.secondary).padding(.leading, 16) }
        }.padding(.vertical, 2)
    }
    func bar(_ parts: [Part], _ total: Int64) -> some View {
        GeometryReader { g in
            HStack(spacing: 0) { ForEach(parts.filter { $0.bytes > 0 }, id: \.self) { p in Rectangle().fill(tint(p.safety)).frame(width: g.size.width * Double(p.bytes) / Double(max(1, total))) } }
                .clipShape(Capsule())
        }.frame(height: 7)
    }
    var body: some View {
        List {
            Section {
                Text(inv.intro).foregroundStyle(.secondary)
                HStack(spacing: 14) {
                    ForEach([("safe", "rebuilds itself"), ("review", "has a cost"), ("risky", "can hold your data"), ("keep", "manage in the app")], id: \.0) { k in
                        HStack(spacing: 4) { Circle().fill(tint(k.0)).frame(width: 8, height: 8); Text(k.1).font(.caption) }
                    }
                }
            }
            ForEach(inv.items) { it in
                let all = (it.parts ?? []) + (it.groups ?? []).flatMap(\.parts)
                DisclosureGroup {
                    ForEach(it.notes ?? [], id: \.self) { n in Text(n).font(.caption).foregroundStyle(.secondary) }
                    ForEach(it.groups ?? [], id: \.self) { g in
                        DisclosureGroup {
                            ForEach(g.parts.filter { $0.bytes > 0 }, id: \.self) { partRow($0) }
                        } label: {
                            HStack { Image(systemName: "person.crop.circle"); Text(g.name).bold(); Text(g.note ?? "").font(.caption).foregroundStyle(.secondary); Spacer(); Text(human(g.bytes)).monospacedDigit() }
                        }
                    }
                    ForEach((it.parts ?? []).filter { $0.bytes > 0 }, id: \.self) { partRow($0) }
                } label: {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text(it.name).font(.headline)
                            if let k = it.kind, !k.isEmpty { Text(k).font(.caption).foregroundStyle(.secondary) }
                            if it.running == true { Text("running").font(.caption2.bold()).foregroundStyle(.orange) }
                            if let a = it.appBytes, a > 0 { Text("app \(human(a))").font(.caption2).foregroundStyle(.secondary) }
                            Spacer()
                            Text(human(it.bytes)).font(.headline.monospacedDigit())
                        }
                        bar(all, it.bytes)
                    }.padding(.vertical, 4)
                }
            }
        }
        .navigationTitle(inv.title)
        .navigationSplitViewColumnWidth(min: 460, ideal: 640)
    }
}

// What changed since the last full scan, per item.
struct RecheckView: View {
    let r: RecheckReport
    let close: () -> Void
    func tint(_ s: String) -> Color { ["gone": .green, "partly gone": .green, "smaller": .green, "larger": .orange][s] ?? .secondary }
    // Changes first, then unchanged items, then items that could not be measured.
    func rank(_ s: String) -> Int { ["gone": 0, "partly gone": 0, "smaller": 0, "larger": 1, "unchanged": 2][s] ?? 3 }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Recheck").font(.title.bold())
            Text("Compared with the full scan of \(r.baseScanAt.formatted(date: .abbreviated, time: .shortened)).").foregroundStyle(.secondary)
            HStack(spacing: 28) {
                VStack(alignment: .leading) { Text("Freed by these items").font(.caption).foregroundStyle(.secondary); Text(human(r.freed)).font(.title2.bold()).foregroundStyle(.green) }
                VStack(alignment: .leading) { Text("Free space then").font(.caption).foregroundStyle(.secondary); Text(human(r.volumeBefore.available)).font(.title2.bold()) }
                VStack(alignment: .leading) { Text("Free space now").font(.caption).foregroundStyle(.secondary); Text(human(r.volumeNow.available)).font(.title2.bold()) }
            }
            Table(r.items.sorted { (rank($0.status), -($0.before - $0.now)) < (rank($1.status), -($1.before - $1.now)) }) {
                TableColumn("Status") { i in Text(i.status.uppercased()).font(.caption.bold()).foregroundStyle(tint(i.status)) }.width(100)
                TableColumn("Before") { i in Text(human(i.before)).monospacedDigit() }.width(80)
                TableColumn("Now") { i in Text(i.status == "not checked" ? "—" : human(i.now)).monospacedDigit().foregroundStyle(i.status == "not checked" ? .secondary : .primary) }.width(80)
                TableColumn("Item") { i in Text(i.title).lineLimit(1).help(i.note ?? "") }
            }.frame(minHeight: 320)
            Text("Free space can take some minutes to change: snapshots and programs that hold deleted files keep the blocks until they let go.").font(.caption).foregroundStyle(.secondary)
            HStack { Spacer(); Button("Done", action: close).keyboardShortcut(.defaultAction) }
        }.padding(24).frame(width: 760, height: 560)
    }
}

@main
struct SpaceAuditApp: App {
    var body: some Scene {
        WindowGroup("SpaceAudit") { ContentView().frame(minWidth: 1000, minHeight: 620) }
    }
}
