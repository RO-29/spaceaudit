// SpaceAudit: native macOS window over the bundled spaceaudit CLI. Read-only; it never deletes.
import SwiftUI
import AppKit
import CoreServices
import UniformTypeIdentifiers

// MARK: - Models

struct Finding: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let rule: String
    let category: String
    let title: String
    let paths: [String]
    var bytes: Int64
    let files: Int64?
    let safety: String
    let confidence: String
    let modified: Date?
    let lastUsed: Date?
    let lastUsedSource: String?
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
    var allocated: Int64?
    let olderDays: Int?

    var sizeKey: Int64 { bytes }
    var levelRank: Int { ["safe": 0, "review": 1, "risky": 2][safety] ?? 3 }
    var modifiedKey: TimeInterval { modified?.timeIntervalSince1970 ?? 0 }
    var actionable: Bool { safety != "keep" && !commands.isEmpty }
}

struct Area: Codable, Hashable, Identifiable, Sendable {
    var id: String { path }
    let path: String
    let bytes: Int64
    let denied: Int?
    let children: [Area]?
}

struct HistoryPoint: Codable, Hashable, Identifiable, Sendable {
    var id: String { "\(run)-\(Int(at.timeIntervalSince1970))" }
    let run: Int
    let at: Date
    let version: String?
    let total: Int64
    let used: Int64
    let available: Int64
    let safe: Int64
    let review: Int64
    let risky: Int64
    let findings: Int
    let seconds: Double
}

struct Part: Codable, Hashable, Identifiable, Sendable {
    var id: String { (path ?? name) + "|\(bytes)" }
    let name: String
    let path: String?
    let bytes: Int64
    let explain: String?
    let safety: String?
    let partial: Bool?
    let top: [String]?
}

struct InvGroup: Codable, Hashable, Identifiable, Sendable {
    var id: String { (path ?? name) + "|\(bytes)" }
    let name: String
    let path: String?
    let note: String?
    let bytes: Int64
    let partsOrNil: [Part]?
    var parts: [Part] { partsOrNil ?? [] }
    enum CodingKeys: String, CodingKey { case name, path, note, bytes, partsOrNil = "parts" }
}

struct InvItem: Codable, Hashable, Identifiable, Sendable {
    var id: String { (path ?? name) + "|\(kind ?? "")" }
    let name: String
    let kind: String?
    let path: String?
    let installed: Bool?
    let running: Bool?
    let appBytes: Int64?
    let bytes: Int64
    let groups: [InvGroup]?
    let parts: [Part]?
    let notes: [String]?
}

struct Inventory: Codable, Hashable, Sendable {
    let key: String
    let title: String
    let intro: String
    let bytes: Int64
    let itemsOrNil: [InvItem]?
    var items: [InvItem] { itemsOrNil ?? [] }
    enum CodingKeys: String, CodingKey { case key, title, intro, bytes, itemsOrNil = "items" }
}

struct Volume: Codable, Equatable, Sendable {
    let mount: String
    let total: Int64
    let used: Int64
    let available: Int64
}

struct Totals: Codable, Equatable, Sendable {
    let safe: Int64
    let review: Int64
    let risky: Int64
    let keep: Int64
}

struct Fact: Codable, Hashable, Identifiable, Sendable {
    var id: String { key + "|" + value }
    let key: String
    let value: String
    let note: String?
}

struct HealthAlert: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let severity: String
    let category: String
    let title: String
    let detail: String
    let metric: String?
    let verify: [String]?
    let commands: [String]?
}

struct BatteryHealth: Codable, Equatable, Sendable {
    let installed: Bool
    let condition: String?
    let maxCapacityPct: Int?
    let currentPct: Int?
    let cycleCount: Int?
    let designCycles: Int?
    let designCapacityMah: Int?
    let nominalCapacityMah: Int?
    let rawMaxCapacityMah: Int?
    let qmaxMah: [Int]?
    let cellVoltagesMv: [Int]?
    let cellSpreadMv: Int?
    let weightedRa: [Int]?
    let tempC: Double?
    let avgTempC: Double?
    let maxTempC: Int?
    let operatingHours: Int?
    let highSocHours: Int?
    let highSocPct: Double?
    let highSocHotHours: Int?
    let externalConnected: Bool?
    let isCharging: Bool?
    let fullyCharged: Bool?
    let adapterWatts: Int?
    let systemPowerInW: Double?
    let vacVoltageLimitMv: Int?
    let permanentFailure: Int?
    let cellDisconnects: Int?
    let limiterTool: String?
    let limiterEnabled: Bool?
    let limiterUpperPct: Int?
    let limiterLowerPct: Int?
}

struct DiskHealth: Codable, Equatable, Sendable {
    let model: String?
    let smartStatus: String?
    let smartDetailSource: String?
    let percentageUsed: Int?
    let availableSpare: Int?
    let availableSpareThresh: Int?
    let criticalWarning: Int?
    let tempC: Int?
    let powerOnHours: Int64?
    let powerCycles: Int64?
    let unsafeShutdowns: Int64?
    let mediaErrors: Int64?
    let totalWrittenTB: Double?
    let totalReadTB: Double?
    let ioErrorsRead: Int64?
    let ioErrorsWrite: Int64?
    let ioRetriesRead: Int64?
    let ioRetriesWrite: Int64?
    let bootWrittenBytes: Int64?
    let bootReadBytes: Int64?
    let writeGBPerDay: Double?
    let readGBPerDay: Double?
    let containerTotalBytes: Int64?
    let containerUsedBytes: Int64?
    let containerFreeBytes: Int64?
    let containerFreePct: Double?
    let prebootBytes: Int64?
    let vmBytes: Int64?
}

struct MemoryHealth: Codable, Equatable, Sendable {
    let totalBytes: Int64?
    let freePct: Int?
    let swapTotalBytes: Int64?
    let swapUsedBytes: Int64?
    let swapoutsBytes: Int64?
    let swapoutsGBPerDay: Double?
    let pageSize: Int64?
    let load1: Double?
    let load5: Double?
    let load15: Double?
    let cpuCount: Int?
}

struct ProcessSignal: Codable, Hashable, Sendable {
    let pid: Int
    let ppid: Int
    let cpuPct: Double
    let rss: Int64
    let elapsed: String
    let command: String
}

struct SimulatorSignal: Codable, Equatable, Sendable {
    let bootedCount: Int?
    let names: [String]?
    let processCount: Int?
    let totalCpuPct: Double?
    let totalRss: Int64?
    let ramSharePct: Double?
}

struct RuntimeHealth: Codable, Equatable, Sendable {
    let uptimeDays: Double?
    let acSleepMin: Int?
    let battSleepMin: Int?
    let simulators: SimulatorSignal?
    let orphanProcs: [ProcessSignal]?
    let topCpuProcs: [ProcessSignal]?
    let topRssProcs: [ProcessSignal]?
}

struct MachineHealth: Codable, Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let host: String
    let source: String
    let address: String?
    let tailscaleDns: String?
    let tailscaleIp: String?
    let model: String?
    let macos: String?
    let online: Bool
    let reachable: Bool
    let error: String?
    let collectedAt: Date
    let status: String
    let criticalCount: Int
    let warnCount: Int
    let volume: Volume
    let battery: BatteryHealth?
    let disk: DiskHealth
    let memory: MemoryHealth
    let runtime: RuntimeHealth
    let alerts: [HealthAlert]
}

struct FleetReport: Codable, Sendable {
    let tool: String
    let version: String
    let generatedAt: Date
    let durationSec: Double
    let local: MachineHealth
    let remotes: [MachineHealth]
}

struct Report: Codable, Sendable {
    let version: String
    let host: String
    let macos: String?
    let home: String?
    let generatedAt: Date
    let durationSec: Double
    var volume: Volume
    let areas: [Area]?
    let unexplained: Int64?
    var totals: Totals
    var findings: [Finding]
    let facts: [Fact]?
    let warnings: [String]?
    let inventories: [Inventory]?
    let health: MachineHealth?
    let fleet: [MachineHealth]?
    let run: Int?
    let history: [HistoryPoint]?
}

struct ScanEvent: Codable, Sendable {
    let step: Int
    let steps: Int
    let title: String
    let detail: String?
    let files: Int64?
    let bytes: Int64?
    let found: Int
    let foundBytes: Int64
    let titles: [String]?
}

struct RecheckItem: Codable, Identifiable, Sendable {
    let id: String
    let title: String
    let safety: String
    let category: String
    let before: Int64
    let now: Int64
    let status: String
    let note: String?
}

struct RecheckReport: Codable, Sendable {
    let checkedAt: Date
    let baseScanAt: Date
    let volumeBefore: Volume
    let volumeNow: Volume
    let freed: Int64
    let items: [RecheckItem]
}

struct LiveVolume: Equatable, Sendable {
    let total: Int64
    let available: Int64
    let importantAvailable: Int64
    let purgeable: Int64
    let updatedAt: Date
}

struct LiveChange: Equatable, Sendable {
    let id: String
    let title: String
    let before: Int64
    let now: Int64
    let status: String
    let updatedAt: Date
    var delta: Int64 { now - before }
}

struct CategoryBlock: Identifiable, Sendable {
    let id: String
    let bytes: Int64
    let count: Int
    let level: String
}

// MARK: - Helpers

func human(_ b: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: b, countStyle: .binary)
}

func signedHuman(_ delta: Int64) -> String {
    if delta == 0 { return "0 B" }
    let sign = delta > 0 ? "+" : "-"
    return sign + human(abs(delta))
}

func color(_ s: String) -> Color {
    switch s {
    case "safe": return Color(red: 0.20, green: 0.66, blue: 0.47)
    case "review": return Color(red: 0.90, green: 0.60, blue: 0.20)
    case "risky": return Color(red: 0.86, green: 0.32, blue: 0.32)
    default: return Color(red: 0.42, green: 0.52, blue: 0.68)
    }
}

func freeSpaceColor(_ avail: Int64) -> Color {
    if avail < 10_000_000_000 { return .red }
    if avail < 25_000_000_000 { return .orange }
    return .primary
}

func clock(_ s: Double) -> String {
    let i = max(0, Int(s))
    return i >= 3600
        ? String(format: "%d:%02d:%02d", i / 3600, i / 60 % 60, i % 60)
        : String(format: "%d:%02d", i / 60, i % 60)
}

func prettyPath(_ p: String, home: String) -> String {
    if p == home { return "~" }
    if p.hasPrefix(home + "/") { return "~/" + p.dropFirst(home.count + 1) }
    return p
}

// Thread-safe shared ISO8601 formatters to avoid per-date allocations during JSON decoding.
final class DateParser: @unchecked Sendable {
    static let shared = DateParser()
    private let lock = NSLock()
    private let withFrac: ISO8601DateFormatter
    private let plain: ISO8601DateFormatter

    private init() {
        withFrac = ISO8601DateFormatter()
        withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
    }

    func parse(_ s: String) -> Date? {
        lock.lock(); defer { lock.unlock() }
        return withFrac.date(from: s) ?? plain.date(from: s)
    }

    func format(_ d: Date) -> String {
        lock.lock(); defer { lock.unlock() }
        return plain.string(from: d)
    }
}

extension JSONDecoder.DateDecodingStrategy {
    static let iso8601withFractions = custom { d in
        let s = try d.singleValueContainer().decode(String.self)
        return DateParser.shared.parse(s) ?? Date(timeIntervalSince1970: 0)
    }
}

// Splits raw bytes on 0x0A before UTF-8 decoding so chunk boundaries never corrupt multi-byte runes.
final class LineBuffer: @unchecked Sendable {
    private var pending = Data()
    private let lock = NSLock()

    func add(_ d: Data) -> [String] {
        lock.lock(); defer { lock.unlock() }
        pending.append(d)
        var out: [String] = []
        while let nl = pending.firstIndex(of: 0x0A) {
            out.append(String(decoding: pending[..<nl], as: UTF8.self))
            pending.removeSubrange(...nl)
        }
        return out
    }

    func flush() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard !pending.isEmpty else { return nil }
        let s = String(decoding: pending, as: UTF8.self)
        pending.removeAll()
        return s
    }
}

// Captures plain stderr lines for actionable error reporting when the CLI exits non-zero.
final class StderrCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []

    func append(_ s: String) {
        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        if lines.count < 12 { lines.append(trimmed) }
    }

    func joined() -> String {
        lock.lock(); defer { lock.unlock() }
        return lines.joined(separator: "\n")
    }
}

// Computes totals without double-counting nested paths, matching Go scan.Totals.
func computeTotals(_ findings: [Finding]) -> Totals {
    let sorted = findings.sorted { a, b in
        let la = a.paths.map(\.count).min() ?? Int.max
        let lb = b.paths.map(\.count).min() ?? Int.max
        return la < lb
    }
    var seenReclaim: [String] = [], seenKeep: [String] = []
    var safe: Int64 = 0, review: Int64 = 0, risky: Int64 = 0, keep: Int64 = 0
    for f in sorted {
        let isKeep = f.safety == "keep"
        let bucket = isKeep ? seenKeep : seenReclaim
        let nested = !f.paths.isEmpty && f.paths.allSatisfy { p in
            bucket.contains { p == $0 || p.hasPrefix($0 + "/") }
        }
        if nested { continue }
        if isKeep {
            seenKeep.append(contentsOf: f.paths)
        } else {
            seenReclaim.append(contentsOf: f.paths)
        }
        switch f.safety {
        case "safe": safe += f.bytes
        case "review": review += f.bytes
        case "risky": risky += f.bytes
        default: keep += f.bytes
        }
    }
    return Totals(safe: safe, review: review, risky: risky, keep: keep)
}

// Precomputed report index so SwiftUI views do not filter/group on every body evaluation.
struct SpotlightOverview: Equatable, Sendable {
    static let empty = SpotlightOverview(indexingStatus: nil, exclusionsValue: nil, exclusionsNote: nil, unexcluded: nil, staleExclusions: nil)

    let indexingStatus: String?
    let exclusionsValue: String?
    let exclusionsNote: String?
    let unexcluded: Finding?
    let staleExclusions: Finding?

    var hasData: Bool {
        indexingStatus != nil || exclusionsValue != nil || unexcluded != nil || staleExclusions != nil
    }
    var needsAttention: Bool {
        unexcluded != nil || staleExclusions != nil
    }
}

struct WorktreeEcosystemStatus: Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let status: String
    let detail: String?
    let bytes: Int64
    let isWarning: Bool
    let finding: Finding?

    var isOptimized: Bool { finding == nil }
}

struct WorktreeOverview: Equatable, Sendable {
    static let empty = WorktreeOverview(ecosystems: [], worktreeCount: 0, safeWorktreeCount: 0, worktreeBytes: 0)

    let ecosystems: [WorktreeEcosystemStatus]
    let worktreeCount: Int
    let safeWorktreeCount: Int
    let worktreeBytes: Int64

    var hasData: Bool {
        !ecosystems.isEmpty || worktreeCount > 0
    }
}

struct ReportIndex: Sendable {
    static let empty = ReportIndex(
        counts: ["all": 0, "safe": 0, "review": 0, "risky": 0, "keep": 0],
        categories: [],
        byID: [:],
        maxBytesByLevel: [:],
        topSafe: [],
        categoryBlocks: [],
        partialCount: 0,
        noFullDisk: false,
        reclaimTotal: 0,
        pathIndex: [],
        spotlight: .empty,
        worktrees: .empty
    )

    let counts: [String: Int]
    let categories: [String]
    let byID: [String: Finding]
    let maxBytesByLevel: [String: Int64]
    let topSafe: [Finding]
    let categoryBlocks: [CategoryBlock]
    let partialCount: Int
    let noFullDisk: Bool
    let reclaimTotal: Int64
    let pathIndex: [(path: String, id: String)]
    let spotlight: SpotlightOverview
    let worktrees: WorktreeOverview

    static func build(from r: Report) -> ReportIndex {
        var counts = ["all": r.findings.count, "safe": 0, "review": 0, "risky": 0, "keep": 0]
        var catSet = Set<String>()
        var byID: [String: Finding] = Dictionary(minimumCapacity: r.findings.count)
        var maxBy: [String: Int64] = ["all": 1, "safe": 1, "review": 1, "risky": 1, "keep": 1]
        var partialCount = 0
        var pathIndex: [(path: String, id: String)] = []
        pathIndex.reserveCapacity(r.findings.count)

        for f in r.findings {
            counts[f.safety, default: 0] += 1
            catSet.insert(f.category)
            byID[f.id] = f
            if f.bytes > (maxBy["all"] ?? 1) { maxBy["all"] = f.bytes }
            if f.bytes > (maxBy[f.safety] ?? 1) { maxBy[f.safety] = f.bytes }
            if f.partial == true { partialCount += 1 }
            for p in f.paths where !p.isEmpty {
                pathIndex.append((path: p, id: f.id))
            }
        }

        let topSafe = Array(r.findings.filter { $0.safety == "safe" && $0.bytes > 0 }.sorted { $0.bytes > $1.bytes }.prefix(6))

        // Deduplicate nested paths in category treemap blocks so category sums match headline totals.
        let nonKeep = r.findings.filter { $0.safety != "keep" && $0.bytes > 0 }.sorted { a, b in
            (a.paths.map(\.count).min() ?? Int.max) < (b.paths.map(\.count).min() ?? Int.max)
        }
        var seen: [String] = []
        var catBytes: [String: Int64] = [:]
        var catCount: [String: Int] = [:]
        var catLevelBytes: [String: [String: Int64]] = [:]
        for f in nonKeep {
            let nested = !f.paths.isEmpty && f.paths.allSatisfy { p in
                seen.contains { p == $0 || p.hasPrefix($0 + "/") }
            }
            if nested { continue }
            seen.append(contentsOf: f.paths)
            catBytes[f.category, default: 0] += f.bytes
            catCount[f.category, default: 0] += 1
            catLevelBytes[f.category, default: [:]][f.safety, default: 0] += f.bytes
        }
        var blocks = catBytes.map { cat, bytes -> CategoryBlock in
            let dom = catLevelBytes[cat]?.max { $0.value < $1.value }?.key ?? "review"
            return CategoryBlock(id: cat, bytes: bytes, count: catCount[cat] ?? 0, level: dom)
        }.sorted { $0.bytes > $1.bytes }
        if blocks.count > 14 {
            let rest = blocks[14...]
            blocks = Array(blocks.prefix(14)) + [CategoryBlock(
                id: "Other",
                bytes: rest.reduce(0) { $0 + $1.bytes },
                count: rest.reduce(0) { $0 + $1.count },
                level: "review"
            )]
        }

        let factsByKey = Dictionary((r.facts ?? []).map { ($0.key, $0) }, uniquingKeysWith: { _, latest in latest })
        let byRule = Dictionary(r.findings.map { ($0.rule, $0) }, uniquingKeysWith: { first, _ in first })
        let spotlight = SpotlightOverview(
            indexingStatus: factsByKey["spotlight indexing"]?.value,
            exclusionsValue: factsByKey["spotlight exclusions"]?.value,
            exclusionsNote: factsByKey["spotlight exclusions"]?.note,
            unexcluded: byRule["spotlight-unexcluded"],
            staleExclusions: byRule["spotlight-stale-exclusions"]
        )
        var ecosystems: [WorktreeEcosystemStatus] = []
        if let f = byRule["worktree-opt-node"] {
            ecosystems.append(WorktreeEcosystemStatus(id: "node", name: "Node / pnpm", status: "Needs optimization", detail: f.reasons.first, bytes: f.bytes, isWarning: false, finding: f))
        } else if let fact = factsByKey["node worktree cache"] {
            ecosystems.append(WorktreeEcosystemStatus(id: "node", name: "Node / pnpm", status: fact.value, detail: fact.note, bytes: 0, isWarning: false, finding: nil))
        }
        if let f = byRule["worktree-opt-rust"] {
            let warn = f.title.localizedCaseInsensitiveContains("warning")
            ecosystems.append(WorktreeEcosystemStatus(id: "rust", name: "Rust / Cargo", status: warn ? "Shared target-dir warning" : "kache not configured", detail: f.reasons.first, bytes: f.bytes, isWarning: warn, finding: f))
        } else if let fact = factsByKey["rust worktree cache"] {
            ecosystems.append(WorktreeEcosystemStatus(id: "rust", name: "Rust / Cargo", status: fact.value, detail: fact.note, bytes: 0, isWarning: false, finding: nil))
        }
        if let f = byRule["worktree-opt-go"] {
            ecosystems.append(WorktreeEcosystemStatus(id: "go", name: "Go", status: "Needs optimization", detail: f.reasons.first, bytes: f.bytes, isWarning: false, finding: f))
        } else if let fact = factsByKey["go worktree cache"] {
            ecosystems.append(WorktreeEcosystemStatus(id: "go", name: "Go", status: fact.value, detail: fact.note, bytes: 0, isWarning: false, finding: nil))
        }
        let wtFindings = r.findings.filter { $0.rule == "git-worktree" }
        let worktrees = WorktreeOverview(
            ecosystems: ecosystems,
            worktreeCount: wtFindings.count,
            safeWorktreeCount: wtFindings.filter { $0.safety == "safe" }.count,
            worktreeBytes: wtFindings.reduce(0) { $0 + $1.bytes }
        )

        let noFDA = factsByKey["full disk access"]?.value == "no"
        let reclaim = r.totals.safe + r.totals.review + r.totals.risky
        return ReportIndex(
            counts: counts,
            categories: catSet.sorted(),
            byID: byID,
            maxBytesByLevel: maxBy,
            topSafe: topSafe,
            categoryBlocks: blocks,
            partialCount: partialCount,
            noFullDisk: noFDA,
            reclaimTotal: reclaim,
            pathIndex: pathIndex,
            spotlight: spotlight,
            worktrees: worktrees
        )
    }

    func matchingFindingIDs(for changedDirs: [String]) -> Set<String> {
        var matched = Set<String>()
        for dir in changedDirs {
            let clean = dir.hasSuffix("/") ? String(dir.dropLast()) : dir
            guard !clean.isEmpty else { continue }
            for entry in pathIndex {
                let p = entry.path
                if p == clean || p.hasPrefix(clean + "/") || clean.hasPrefix(p + "/") {
                    matched.insert(entry.id)
                }
            }
        }
        return matched
    }
}

// MARK: - FSEvents Watcher

// Native CoreServices FSEvents stream on $HOME; coalesces kernel events with zero polling overhead.
final class HomeWatcher: @unchecked Sendable {
    private var stream: FSEventStreamRef?
    private let queue = DispatchQueue(label: "io.github.ro-29.spaceaudit.fsevents", qos: .utility)
    private let onPaths: @Sendable ([String]) -> Void
    private let ignoredPrefixes: [String]

    init(home: String, onPaths: @escaping @Sendable ([String]) -> Void) {
        self.onPaths = onPaths
        self.ignoredPrefixes = [
            home + "/Library/Application Support/spaceaudit",
            home + "/Library/Logs/SpaceAudit",
            home + "/spaceaudit-reports",
            home + "/Library/Caches/io.github.ro-29.spaceaudit"
        ]
    }

    func start(path: String) {
        stop()
        var ctx = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let callback: FSEventStreamCallback = { _, info, _, eventPaths, _, _ in
            guard let info else { return }
            let watcher = Unmanaged<HomeWatcher>.fromOpaque(info).takeUnretainedValue()
            let paths = unsafeBitCast(eventPaths, to: NSArray.self) as? [String] ?? []
            watcher.handle(paths)
        }
        let flags = FSEventStreamCreateFlags(kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagIgnoreSelf)
        guard let s = FSEventStreamCreate(nil, callback, &ctx, [path] as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 3.0, flags) else {
            return
        }
        FSEventStreamSetDispatchQueue(s, queue)
        FSEventStreamStart(s)
        stream = s
    }

    func stop() {
        guard let s = stream else { return }
        FSEventStreamStop(s)
        FSEventStreamInvalidate(s)
        FSEventStreamRelease(s)
        stream = nil
    }

    private func handle(_ raw: [String]) {
        let filtered = raw.filter { p in
            !ignoredPrefixes.contains { p == $0 || p.hasPrefix($0 + "/") }
        }
        if !filtered.isEmpty { onPaths(filtered) }
    }

    deinit {
        stop()
    }
}

// MARK: - Explicit State Machines

enum RunKind: Equatable {
    case quickScan
    case fullScan
    case fullRecheck

    var isRecheck: Bool { self == .fullRecheck }
    var isQuick: Bool { self == .quickScan }
    var defaultSteps: Int { self == .quickScan ? 7 : 10 }
    var initialProgress: String {
        switch self {
        case .quickScan: return "Starting quick scan"
        case .fullScan: return "Starting full scan"
        case .fullRecheck: return "Rechecking the items of the last full scan"
        }
    }
}

enum RunOrigin: Equatable {
    case foregroundBlocking
    case userBackground
    case autoBackground

    var isBackground: Bool { self != .foregroundBlocking }
    var isAuto: Bool { self == .autoBackground }
    var reportsErrorsToUser: Bool { self != .autoBackground }
}

enum StartDecision: Equatable {
    case start
    case preemptAutoThenStart
    case ignore
}

struct ActiveRun {
    let id: UUID
    let kind: RunKind
    let origin: RunOrigin
    let started: Date
    let process: Process
    var sheetOpen: Bool
}

enum RunnerState {
    case idle
    case running(ActiveRun)

    var active: ActiveRun? {
        if case .running(let run) = self { return run }
        return nil
    }
    var isRunning: Bool { active != nil }
    var isBackground: Bool { active?.origin.isBackground ?? false }
    var isForegroundBlocking: Bool { active?.origin == .foregroundBlocking }
    var isAutoBackground: Bool { active?.origin.isAuto ?? false }
    var blocksUserStart: Bool { active.map { !$0.origin.isAuto } ?? false }
    var isSheetOpen: Bool { active?.sheetOpen ?? false }

    func decisionForStart(auto: Bool) -> StartDecision {
        guard case .running(let current) = self else { return .start }
        return (current.origin.isAuto && !auto) ? .preemptAutoThenStart : .ignore
    }

    static func origin(auto: Bool, hasReport: Bool) -> RunOrigin {
        if auto { return .autoBackground }
        return hasReport ? .userBackground : .foregroundBlocking
    }
}

enum LiveMode: Equatable {
    case active
    case paused
}

struct LiveEnvironment: Equatable {
    var isSleeping = false
    var isHidden = false
    var isLowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
}

struct ActiveTargetedRecheck {
    let id: UUID
    let ids: [String]
    let process: Process
}

enum TargetedRecheckState {
    case idle
    case running(ActiveTargetedRecheck)

    var active: ActiveTargetedRecheck? {
        if case .running(let r) = self { return r }
        return nil
    }
    var isRunning: Bool { active != nil }
}

enum ActiveSheet: Identifiable {
    case scanDetails
    case recheck(RecheckReport)

    var id: String {
        switch self {
        case .scanDetails: return "scanDetails"
        case .recheck(let r): return "recheck-\(r.checkedAt.timeIntervalSince1970)"
        }
    }
}

enum FDABannerState: Equatable {
    case hidden
    case off(partialCount: Int)
    case grantedNeedsRescan(scanning: Bool)

    static func resolve(hasFDA: Bool, noFullDisk: Bool, partialCount: Int, scanRunning: Bool, dismissedForGrant: Bool?) -> FDABannerState {
        if dismissedForGrant == hasFDA { return .hidden }
        if !hasFDA { return .off(partialCount: partialCount) }
        if noFullDisk { return .grantedNeedsRescan(scanning: scanRunning) }
        return .hidden
    }
}

enum SafetyFilter: String, CaseIterable, Hashable {
    case all, safe, review, risky, keep

    var title: String { rawValue.capitalized }

    func matches(_ safety: String) -> Bool {
        self == .all || safety == rawValue
    }
}

enum SidebarRoute: Hashable {
    case overview
    case health
    case folders
    case findings(SafetyFilter)
    case inventory(String)

    init(cliArg: String) {
        if cliArg == "overview" { self = .overview }
        else if cliArg == "health" || cliArg == "fleet" { self = .health }
        else if cliArg == "areas" || cliArg == "folders" { self = .folders }
        else if cliArg.hasPrefix("inv:") { self = .inventory(String(cliArg.dropFirst(4))) }
        else if let f = SafetyFilter(rawValue: cliArg) { self = .findings(f) }
        else { self = .overview }
    }
}

// MARK: - Scanner Engine

@MainActor
final class Scanner: ObservableObject {
    @Published var report: Report?
    @Published var index: ReportIndex = .empty
    @Published var diskHistory: [HistoryPoint] = []
    @Published var liveVolume: LiveVolume?
    @Published var sessionStartAvailable: Int64?
    @Published var liveChanges: [String: LiveChange] = [:]

    @Published private(set) var runnerState: RunnerState = .idle
    @Published private(set) var liveMode: LiveMode = .active
    @Published private(set) var env = LiveEnvironment()
    @Published private(set) var targetedRecheck: TargetedRecheckState = .idle
    @Published var hasFullDiskAccess = Scanner.checkFullDiskAccess()
    @Published var recheckResult: RecheckReport?
    @Published var fleetHealth: FleetReport?
    @Published var refreshingHealth = false
    @Published var error: String?

    @Published var progress = ""
    @Published var event: ScanEvent?
    @Published var stepTitles: [Int: String] = [:]
    @Published var files: Int64 = 0
    @Published var bytesRead: Int64 = 0
    @Published var currentPath = ""

    @Published var stepDurations: [Double]?
    @Published var stepStarts: [Int: Date] = [:]
    @Published var foundAtStep: [Int: Int] = [:]
    @Published var rate: [Double] = []
    @Published var byteRate: [Double] = []

    private var lastSample: (Date, Int64, Int64)?
    private var homeWatcher: HomeWatcher?
    private var volumeTimer: Timer?
    private var refreshTimer: Timer?
    private var debounceWork: DispatchWorkItem?
    private var pendingIDs = Set<String>()
    private var lastSavedMtime: Date?
    private var observers: [NSObjectProtocol] = []
    private var healthProcess: Process?

    let homePath = FileManager.default.homeDirectoryForCurrentUser.path

    var liveEnabled: Bool { liveMode == .active }
    var liveRechecking: Bool { targetedRecheck.isRunning }

    var liveStatusText: String {
        Self.computeLiveStatus(
            mode: liveMode,
            env: env,
            primaryRunning: runnerState.isRunning,
            targetedRunning: targetedRecheck.isRunning
        )
    }

    var presentedSheet: ActiveSheet? {
        if runnerState.isSheetOpen { return .scanDetails }
        if let r = recheckResult { return .recheck(r) }
        return nil
    }

    nonisolated static func computeLiveStatus(mode: LiveMode, env: LiveEnvironment, primaryRunning: Bool, targetedRunning: Bool) -> String {
        switch mode {
        case .paused:
            return "Paused"
        case .active:
            if env.isSleeping { return "Paused (sleep)" }
            if env.isLowPower { return "Live (Low Power)" }
            if primaryRunning || targetedRunning { return "Live · Updating" }
            if env.isHidden { return "Live (idle)" }
            return "Live"
        }
    }

    var cli: URL {
        if let u = Bundle.main.url(forResource: "spaceaudit", withExtension: nil) { return u }
        let local = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/spaceaudit")
        if FileManager.default.isExecutableFile(atPath: local.path) { return local }
        return URL(fileURLWithPath: "/usr/local/bin/spaceaudit")
    }

    nonisolated static let stateDir: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/spaceaudit")
    nonisolated static let lockURL: URL = stateDir.appendingPathComponent(".lock")
    nonisolated static let lastScanURL: URL = stateDir.appendingPathComponent("last-scan.json")
    nonisolated static let historyURL: URL = stateDir.appendingPathComponent("history.jsonl")
    nonisolated static let scheduledReport: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("spaceaudit-reports/spaceaudit-latest.html")

    nonisolated static let logURL: URL = {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/SpaceAudit")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("scan.log")
    }()

    nonisolated static func log(_ line: String) {
        let text = "\(DateParser.shared.format(Date())) \(line)\n"
        if let h = try? FileHandle(forWritingTo: logURL) {
            h.seekToEndOfFile()
            h.write(Data(text.utf8))
            try? h.close()
        } else {
            try? Data(text.utf8).write(to: logURL)
        }
    }

    // Takes the same shared flock as Go's state.Load so reads never collide with state.Save.
    @_silgen_name("flock")
    nonisolated private static func bsdFlock(_ fd: Int32, _ operation: Int32) -> Int32

    nonisolated private static func withStateReadLock<T>(_ body: () -> T) -> T {
        let fd = Darwin.open(lockURL.path, O_RDONLY)
        if fd < 0 { return body() }
        defer { Darwin.close(fd) }
        if bsdFlock(fd, LOCK_SH) == 0 {
            defer { _ = bsdFlock(fd, LOCK_UN) }
            return body()
        }
        return body()
    }

    init() {
        installLifecycleObservers()
    }

    private func installLifecycleObservers() {
        let nc = NotificationCenter.default
        let wnc = NSWorkspace.shared.notificationCenter
        observers.append(nc.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.shutdown() }
        })
        observers.append(nc.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.env.isHidden = true }
        })
        observers.append(nc.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.onReturnToForeground() }
        })
        observers.append(nc.addObserver(forName: NSApplication.didUnhideNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.onReturnToForeground() }
        })
        observers.append(nc.addObserver(forName: Notification.Name.NSProcessInfoPowerStateDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.env.isLowPower = ProcessInfo.processInfo.isLowPowerModeEnabled }
        })
        observers.append(wnc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.env.isSleeping = true
                self.cancelTargetedRecheck(clearPending: false)
                if self.runnerState.isAutoBackground {
                    self.cancel(reason: "system sleep")
                }
            }
        })
        observers.append(wnc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.env.isSleeping = false
                self.onReturnToForeground()
            }
        })
    }

    private func onReturnToForeground() {
        env.isHidden = false
        env.isLowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
        refreshFullDiskAccess(autoRescanIfGranted: true)
        pollVolume()
        if liveMode == .active {
            reloadIfNewerOnDisk()
            flushPendingRechecks()
        }
    }

    var allMachines: [MachineHealth] {
        if let fh = fleetHealth {
            if let rep = report, rep.health != nil, rep.generatedAt > fh.generatedAt {
                return [rep.health!] + (rep.fleet ?? [])
            }
            return [fh.local] + fh.remotes
        }
        if let h = report?.health {
            return [h] + (report?.fleet ?? [])
        }
        return []
    }

    var fleetCriticalCount: Int { allMachines.reduce(0) { $0 + $1.criticalCount } }
    var fleetWarnCount: Int { allMachines.reduce(0) { $0 + $1.warnCount } }

    func refreshHealth() {
        guard !refreshingHealth else { return }
        refreshingHealth = true
        let exe = cli
        let p = Process()
        p.executableURL = exe
        p.arguments = ["health", "--json"]
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        healthProcess = p
        Scanner.log("health refresh start")
        Task.detached(priority: .utility) {
            do { try p.run() } catch {
                await MainActor.run {
                    self.healthProcess = nil
                    self.refreshingHealth = false
                }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601withFractions
            let res = try? dec.decode(FleetReport.self, from: data)
            await MainActor.run {
                self.healthProcess = nil
                self.refreshingHealth = false
                if let res {
                    self.fleetHealth = res
                    Scanner.log("health refresh done: \(1 + res.remotes.count) mac(s)")
                }
            }
        }
    }

    func shutdown() {
        homeWatcher?.stop()
        homeWatcher = nil
        volumeTimer?.invalidate()
        volumeTimer = nil
        refreshTimer?.invalidate()
        refreshTimer = nil
        healthProcess?.terminate()
        healthProcess = nil
        cancelTargetedRecheck(clearPending: true)
        cancel(reason: "app terminating")
    }

    func setScanSheetOpen(_ open: Bool) {
        guard case .running(var run) = runnerState else { return }
        run.sheetOpen = open
        runnerState = .running(run)
    }

    func dismissSheet() {
        if runnerState.isSheetOpen {
            setScanSheetOpen(false)
        } else {
            recheckResult = nil
        }
    }

    // Loads last-scan.json and history.jsonl under LOCK_SH so launch never shows a blank screen or torn JSON.
    @discardableResult
    func loadCachedState() -> Bool {
        let snapshot: (history: [HistoryPoint], data: Data?, mtime: Date?) = Self.withStateReadLock {
            let hist = Self.readHistoryUnlocked(limit: 120)
            let data = try? Data(contentsOf: Self.lastScanURL)
            let mtime = Self.fileMtime(Self.lastScanURL)
            return (hist, data, mtime)
        }
        if !snapshot.history.isEmpty { diskHistory = snapshot.history }
        guard let data = snapshot.data else { return false }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601withFractions
        guard let saved = try? dec.decode(Report.self, from: data) else { return false }
        lastSavedMtime = snapshot.mtime
        applyReport(saved, clearChanges: true)
        return true
    }

    func reloadIfNewerOnDisk() {
        guard !runnerState.isRunning, !targetedRecheck.isRunning, let mtime = Self.fileMtime(Self.lastScanURL) else { return }
        if lastSavedMtime == nil || mtime > lastSavedMtime! {
            _ = loadCachedState()
        }
    }

    nonisolated static func checkFullDiskAccess() -> Bool {
        let paths = [
            "/Library/Application Support/com.apple.TCC/TCC.db",
            FileManager.default.homeDirectoryForCurrentUser.path + "/Library/Application Support/com.apple.TCC/TCC.db"
        ]
        for p in paths {
            let fd = Darwin.open(p, O_RDONLY)
            if fd >= 0 {
                Darwin.close(fd)
                return true
            }
        }
        return false
    }

    func refreshFullDiskAccess(autoRescanIfGranted: Bool = false) {
        let wasGranted = hasFullDiskAccess
        let nowGranted = Self.checkFullDiskAccess()
        hasFullDiskAccess = nowGranted
        if autoRescanIfGranted && !wasGranted && nowGranted && index.noFullDisk && liveMode == .active && !runnerState.isRunning {
            let skipHistory = (diskHistory.last.map { Date().timeIntervalSince($0.at) } ?? 99999) < 1800
            scan(quick: false, lowPriority: true, noHistory: skipHistory, auto: true)
        }
    }

    nonisolated private static func fileMtime(_ url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
    }

    nonisolated static func readHistory(limit: Int) -> [HistoryPoint] {
        withStateReadLock { readHistoryUnlocked(limit: limit) }
    }

    nonisolated private static func readHistoryUnlocked(limit: Int) -> [HistoryPoint] {
        guard let text = try? String(contentsOf: historyURL, encoding: .utf8) else { return [] }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601withFractions
        var out: [HistoryPoint] = []
        for line in text.split(separator: "\n") {
            if let pt = try? dec.decode(HistoryPoint.self, from: Data(line.utf8)) {
                out.append(pt)
            }
        }
        return out.count > limit ? Array(out.suffix(limit)) : out
    }

    private func applyReport(_ r: Report, clearChanges: Bool) {
        report = r
        index = ReportIndex.build(from: r)
        if let h = r.history, !h.isEmpty {
            diskHistory = h
        } else {
            let loaded = Self.readHistory(limit: 120)
            if !loaded.isEmpty { diskHistory = loaded }
        }
        if clearChanges { liveChanges = [:] }
    }

    private func ensureHomeWatcher() {
        guard liveMode == .active, homeWatcher == nil else { return }
        let watcher = HomeWatcher(home: homePath) { [weak self] paths in
            Task { @MainActor in self?.handleFileSystemChanges(paths) }
        }
        watcher.start(path: homePath)
        homeWatcher = watcher
    }

    func startLiveMonitoring() {
        pollVolume()
        if volumeTimer == nil {
            volumeTimer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.onVolumeTick() }
            }
        }
        if refreshTimer == nil {
            refreshTimer = Timer.scheduledTimer(withTimeInterval: 900.0, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.maybePeriodicRefresh() }
            }
        }
        ensureHomeWatcher()
        if allMachines.isEmpty {
            refreshHealth()
        }
    }

    func toggleLive() {
        switch liveMode {
        case .paused:
            liveMode = .active
            ensureHomeWatcher()
            pollVolume()
            reloadIfNewerOnDisk()
            flushPendingRechecks()
        case .active:
            liveMode = .paused
            homeWatcher?.stop()
            homeWatcher = nil
            cancelTargetedRecheck(clearPending: true)
            if runnerState.isAutoBackground {
                cancel(reason: "live paused")
            }
        }
    }

    private func onVolumeTick() {
        guard liveMode == .active, !env.isSleeping, !env.isHidden else { return }
        pollVolume()
        reloadIfNewerOnDisk()
    }

    func pollVolume() {
        let url = URL(fileURLWithPath: homePath)
        guard let vals = try? url.resourceValues(forKeys: [
            .volumeTotalCapacityKey,
            .volumeAvailableCapacityKey,
            .volumeAvailableCapacityForImportantUsageKey
        ]) else { return }
        let total = Int64(vals.volumeTotalCapacity ?? 0)
        let avail = Int64(vals.volumeAvailableCapacity ?? 0)
        let important = vals.volumeAvailableCapacityForImportantUsage ?? avail
        let purgeable = max(0, important - avail)
        let lv = LiveVolume(total: total, available: avail, importantAvailable: important, purgeable: purgeable, updatedAt: Date())
        if sessionStartAvailable == nil { sessionStartAvailable = avail }
        liveVolume = lv
    }

    var currentAvailableBytes: Int64 {
        liveVolume?.available ?? report?.volume.available ?? 0
    }

    var currentTotalBytes: Int64 {
        liveVolume?.total ?? report?.volume.total ?? 0
    }

    var sessionDeltaBytes: Int64 {
        guard let start = sessionStartAvailable, let now = liveVolume?.available else { return 0 }
        return now - start
    }

    private func handleFileSystemChanges(_ paths: [String]) {
        guard liveMode == .active, !env.isSleeping, report != nil else { return }
        let matched = index.matchingFindingIDs(for: paths)
        guard !matched.isEmpty else { return }
        pendingIDs.formUnion(matched)
        debounceWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            Task { @MainActor in self?.flushPendingRechecks() }
        }
        debounceWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0, execute: work)
    }

    private func flushPendingRechecks() {
        guard liveMode == .active, !env.isSleeping, !runnerState.isRunning, !targetedRecheck.isRunning, !pendingIDs.isEmpty else { return }
        let batch = Array(pendingIDs.prefix(25))
        pendingIDs.subtract(batch)
        runLiveTargetedRecheck(ids: batch)
    }

    private func maybePeriodicRefresh() {
        guard liveMode == .active, !env.isSleeping, !env.isHidden, !env.isLowPower, !runnerState.isRunning, !targetedRecheck.isRunning else { return }
        let age = report.map { Date().timeIntervalSince($0.generatedAt) } ?? 99999
        if age >= 840 {
            let skipHistory = (diskHistory.last.map { Date().timeIntervalSince($0.at) } ?? 99999) < 1800
            scan(quick: false, lowPriority: true, noHistory: skipHistory, auto: true)
        }
    }

    private func cancelTargetedRecheck(clearPending: Bool) {
        debounceWork?.cancel()
        debounceWork = nil
        if case .running(let active) = targetedRecheck {
            if !clearPending {
                pendingIDs.formUnion(active.ids)
            }
            targetedRecheck = .idle
            active.process.terminate()
        }
        if clearPending {
            pendingIDs.removeAll()
        }
    }

    func cancel(reason: String = "user cancelled") {
        guard case .running(let run) = runnerState else { return }
        Scanner.log("\(run.kind.isRecheck ? "recheck" : "scan") cancelled (\(reason))")
        runnerState = .idle
        run.process.terminate()
    }

    nonisolated static func lastDurations(quick: Bool) -> [Double]? {
        guard let text = try? String(contentsOf: logURL, encoding: .utf8) else { return nil }
        var starts: [Int: Date] = [:], steps = 0, inRun = false, best: [Double]?
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 1)
            guard parts.count == 2, let t = DateParser.shared.parse(String(parts[0])) else { continue }
            let rest = parts[1]
            if rest.hasPrefix("scan start") {
                inRun = rest.hasPrefix("scan start quick=\(quick)")
                starts = [:]; steps = 0
                continue
            }
            guard inRun else { continue }
            if rest.hasPrefix("step ") {
                let nums = rest.dropFirst(5).prefix { $0 != " " }.split(separator: "/")
                guard nums.count == 2, let n = Int(nums[0]), let m = Int(nums[1]) else { continue }
                steps = m
                if !rest.contains(" Done found="), starts[n] == nil { starts[n] = t }
            } else if rest.hasPrefix("scan done"), steps > 0, (1...steps).allSatisfy({ starts[$0] != nil }) {
                best = (1...steps).map { i in (i < steps ? starts[i + 1]! : t).timeIntervalSince(starts[i]!) }
                inRun = false
            } else if rest.hasPrefix("scan") {
                inRun = false
            }
        }
        return best
    }

    private func resetTelemetry(for kind: RunKind) {
        progress = kind.initialProgress
        event = nil
        stepTitles = [:]
        files = 0
        bytesRead = 0
        currentPath = ""
        stepDurations = kind.isRecheck ? nil : Scanner.lastDurations(quick: kind.isQuick)
        stepStarts = [:]
        foundAtStep = [:]
        rate = []
        byteRate = []
        lastSample = nil
    }

    func scan(quick: Bool, lowPriority: Bool = false, noHistory: Bool = false, auto: Bool = false) {
        switch runnerState.decisionForStart(auto: auto) {
        case .ignore:
            return
        case .preemptAutoThenStart:
            cancel(reason: "preempted by user scan")
        case .start:
            break
        }
        cancelTargetedRecheck(clearPending: !quick)
        refreshFullDiskAccess()

        let kind: RunKind = quick ? .quickScan : .fullScan
        let origin = RunnerState.origin(auto: auto, hasReport: report != nil)
        let runID = UUID()
        error = nil
        resetTelemetry(for: kind)

        let exe = cli
        Scanner.log("scan start quick=\(quick) lowPriority=\(lowPriority)")
        let p = Process()
        p.executableURL = exe
        var args = ["json", "-o", "-"]
        if quick { args.append("--quick") }
        if lowPriority { args.append("--low-priority") }
        if noHistory { args.append("--no-history") }
        p.arguments = args
        if lowPriority { p.qualityOfService = .utility }
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        runnerState = .running(ActiveRun(id: runID, kind: kind, origin: origin, started: Date(), process: p, sheetOpen: false))

        let buf = LineBuffer()
        let errCollector = StderrCollector()
        let handleLine: @Sendable (String) -> Void = { line in
            if line.hasPrefix("event: "), let ev = try? JSONDecoder().decode(ScanEvent.self, from: Data(line.dropFirst(7).utf8)) {
                Task { @MainActor in
                    guard self.runnerState.active?.id == runID else { return }
                    self.apply(ev)
                }
                if ev.files == nil { Scanner.log("step \(ev.step)/\(ev.steps) \(ev.title) found=\(ev.found)") }
            } else if line.hasPrefix("progress: ") {
                let t = String(line.dropFirst(10))
                Task { @MainActor in
                    guard self.runnerState.active?.id == runID else { return }
                    self.progress = t
                }
            } else {
                errCollector.append(line)
            }
        }
        err.fileHandleForReading.readabilityHandler = { h in
            let chunk = h.availableData
            if chunk.isEmpty {
                h.readabilityHandler = nil
                if let tail = buf.flush() { handleLine(tail) }
                return
            }
            for line in buf.add(chunk) { handleLine(line) }
        }

        Task.detached(priority: lowPriority ? .utility : .userInitiated) {
            do { try p.run() } catch {
                err.fileHandleForReading.readabilityHandler = nil
                await MainActor.run {
                    guard self.runnerState.active?.id == runID else { return }
                    self.runnerState = .idle
                    let msg = "Cannot start \(exe.path): \(error.localizedDescription)"
                    Scanner.log("scan launch failed: \(msg)")
                    if origin.reportsErrorsToUser {
                        self.error = msg
                    }
                    self.flushPendingRechecks()
                }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            err.fileHandleForReading.readabilityHandler = nil
            let exitCode = p.terminationStatus
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601withFractions
            let result = Result { try dec.decode(Report.self, from: data) }
            let stderrText = errCollector.joined()
            await MainActor.run {
                guard self.runnerState.active?.id == runID else { return }
                self.runnerState = .idle
                switch result {
                case .success(let r):
                    self.applyReport(r, clearChanges: true)
                    self.lastSavedMtime = Self.fileMtime(Self.lastScanURL)
                    self.pollVolume()
                    Scanner.log("scan done findings=\(r.findings.count) seconds=\(Int(r.durationSec))")
                case .failure(let e):
                    let detail = stderrText.isEmpty ? e.localizedDescription : stderrText
                    if origin.reportsErrorsToUser {
                        self.error = "Scan exited with status \(exitCode): \(detail)"
                        Scanner.log("scan failed exit=\(exitCode): \(detail)")
                    } else {
                        Scanner.log("auto background scan failed exit=\(exitCode): \(detail)")
                    }
                }
                self.refreshFullDiskAccess()
                self.flushPendingRechecks()
            }
        }
    }

    private func apply(_ ev: ScanEvent) {
        if let t = ev.titles {
            for (i, name) in t.enumerated() where stepTitles[i + 1] == nil { stepTitles[i + 1] = name }
        }
        if ev.files == nil { stepTitles[ev.step] = ev.title }
        if ev.files == nil, stepStarts[ev.step] == nil, ev.title != "Done" {
            stepStarts[ev.step] = Date()
            foundAtStep[ev.step] = ev.found
        }
        if let f = ev.files {
            let now = Date(), b = ev.bytes ?? bytesRead
            if let (t0, f0, b0) = lastSample {
                let dt = now.timeIntervalSince(t0)
                if dt >= 1 {
                    rate = Array((rate + [max(0, Double(f - f0) / dt)]).suffix(90))
                    byteRate = Array((byteRate + [max(0, Double(b - b0) / dt)]).suffix(90))
                    lastSample = (now, f, b)
                }
            } else {
                lastSample = (now, f, b)
            }
        }
        if let f = ev.files { files = f }
        if let b = ev.bytes { bytesRead = b }
        if let d = ev.detail, !d.isEmpty { currentPath = d }
        event = ev
    }

    // Targeted silent background recheck for FSEvents or single-item "Recheck item" button.
    func runLiveTargetedRecheck(ids: [String]) {
        guard !ids.isEmpty, !runnerState.isRunning, !targetedRecheck.isRunning, report != nil else { return }
        let recheckID = UUID()
        let exe = cli
        let idArg = ids.joined(separator: ",")
        let p = Process()
        p.executableURL = exe
        p.arguments = ["recheck", "--json", "--low-priority", "--ids", idArg]
        p.qualityOfService = .utility
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        targetedRecheck = .running(ActiveTargetedRecheck(id: recheckID, ids: ids, process: p))

        // Drain stderr so the subprocess never blocks on a full pipe buffer.
        err.fileHandleForReading.readabilityHandler = { h in
            if h.availableData.isEmpty { h.readabilityHandler = nil }
        }

        Task.detached(priority: .utility) {
            do { try p.run() } catch {
                err.fileHandleForReading.readabilityHandler = nil
                await MainActor.run {
                    guard self.targetedRecheck.active?.id == recheckID else { return }
                    self.targetedRecheck = .idle
                }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            err.fileHandleForReading.readabilityHandler = nil
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601withFractions
            let parsed = try? dec.decode(RecheckReport.self, from: data)
            await MainActor.run {
                guard self.targetedRecheck.active?.id == recheckID else { return }
                self.targetedRecheck = .idle
                if let r = parsed {
                    self.mergeLiveRecheck(r)
                }
                self.pollVolume()
                self.flushPendingRechecks()
            }
        }
    }

    private func mergeLiveRecheck(_ rr: RecheckReport) {
        guard var rep = report else { return }
        let byID = Dictionary(uniqueKeysWithValues: rr.items.map { ($0.id, $0) })
        var changed = false
        for i in rep.findings.indices {
            guard let item = byID[rep.findings[i].id], item.status != "not checked" else { continue }
            let prev = rep.findings[i].bytes
            if item.now != prev || item.status == "gone" {
                let before = liveChanges[item.id]?.before ?? prev
                rep.findings[i].bytes = item.now
                rep.findings[i].allocated = item.now
                liveChanges[item.id] = LiveChange(
                    id: item.id,
                    title: item.title,
                    before: before,
                    now: item.now,
                    status: item.status,
                    updatedAt: rr.checkedAt
                )
                changed = true
            }
        }
        if changed {
            rep.totals = computeTotals(rep.findings)
            rep.volume = rr.volumeNow
            report = rep
            index = ReportIndex.build(from: rep)
        }
    }

    // Measures again all items of the last full scan and opens the Recheck comparison sheet.
    func runRecheck() {
        switch runnerState.decisionForStart(auto: false) {
        case .ignore:
            return
        case .preemptAutoThenStart:
            cancel(reason: "preempted by user recheck")
        case .start:
            break
        }
        cancelTargetedRecheck(clearPending: false)

        let runID = UUID()
        let origin = RunnerState.origin(auto: false, hasReport: report != nil)
        error = nil
        recheckResult = nil
        resetTelemetry(for: .fullRecheck)

        let exe = cli
        Scanner.log("recheck start")
        let p = Process()
        p.executableURL = exe
        p.arguments = ["recheck", "--json", "--low-priority"]
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        runnerState = .running(ActiveRun(id: runID, kind: .fullRecheck, origin: origin, started: Date(), process: p, sheetOpen: false))

        let buf = LineBuffer()
        let errCollector = StderrCollector()
        let handleLine: @Sendable (String) -> Void = { line in
            if line.hasPrefix("event: "), let ev = try? JSONDecoder().decode(ScanEvent.self, from: Data(line.dropFirst(7).utf8)) {
                Task { @MainActor in
                    guard self.runnerState.active?.id == runID else { return }
                    self.event = ev
                    if let d = ev.detail { self.currentPath = d }
                }
            } else {
                errCollector.append(line)
            }
        }
        err.fileHandleForReading.readabilityHandler = { h in
            let chunk = h.availableData
            if chunk.isEmpty {
                h.readabilityHandler = nil
                if let tail = buf.flush() { handleLine(tail) }
                return
            }
            for line in buf.add(chunk) { handleLine(line) }
        }

        Task.detached(priority: .userInitiated) {
            do { try p.run() } catch {
                err.fileHandleForReading.readabilityHandler = nil
                await MainActor.run {
                    guard self.runnerState.active?.id == runID else { return }
                    self.runnerState = .idle
                    self.error = "Cannot start \(exe.path): \(error.localizedDescription)"
                    self.flushPendingRechecks()
                }
                return
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            err.fileHandleForReading.readabilityHandler = nil
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601withFractions
            let r = try? dec.decode(RecheckReport.self, from: data)
            let stderrText = errCollector.joined()
            await MainActor.run {
                guard let active = self.runnerState.active, active.id == runID else { return }
                let wasSheetOpen = active.sheetOpen
                self.runnerState = .idle
                if let r {
                    self.mergeLiveRecheck(r)
                    self.pollVolume()
                    Scanner.log("recheck done items=\(r.items.count) freed=\(r.freed)")
                    if wasSheetOpen {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                            guard !self.runnerState.isRunning else { return }
                            self.recheckResult = r
                        }
                    } else {
                        self.recheckResult = r
                    }
                } else {
                    self.error = stderrText.isEmpty ? "No full scan to compare against. Run a Full scan first." : stderrText
                }
                self.flushPendingRechecks()
            }
        }
    }

    // Renders a report file instantly from last-scan.json via `spaceaudit render` without rescanning.
    func export(_ kind: String, to url: URL) {
        let exe = cli
        let hasSaved = FileManager.default.fileExists(atPath: Self.lastScanURL.path)
        if !hasSaved {
            error = "Run a Full scan first before exporting a \(kind) report."
            return
        }
        Task.detached(priority: .userInitiated) {
            let p = Process()
            p.executableURL = exe
            p.arguments = ["render", "-f", kind, "-o", url.path, "--no-open"]
            let err = Pipe()
            p.standardError = err
            do {
                try p.run()
                let errData = err.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                let status = p.terminationStatus
                let errMsg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                await MainActor.run {
                    if status == 0 {
                        if kind == "html" { NSWorkspace.shared.open(url) }
                        else { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                    } else {
                        self.error = errMsg.isEmpty ? "Export failed (exit \(status))." : errMsg
                    }
                }
            } catch {
                await MainActor.run {
                    self.error = "Could not run exporter: \(error.localizedDescription)"
                }
            }
        }
    }

    func openHTML() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("spaceaudit-\(Int(Date().timeIntervalSince1970)).html")
        export("html", to: url)
    }
}

// MARK: - Plan & Clipboard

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

func copyToClipboard(_ lines: [String]) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
}

func revealExisting(_ paths: [String], onMissing: (() -> Void)? = nil) {
    let urls = paths.filter { FileManager.default.fileExists(atPath: $0) }.map { URL(fileURLWithPath: $0) }
    if urls.isEmpty {
        onMissing?()
    } else {
        NSWorkspace.shared.activateFileViewerSelecting(urls)
    }
}

// MARK: - Full Disk Access Banner

struct FDABannerView: View {
    let state: FDABannerState
    let cliURL: URL
    let compact: Bool
    let onRescan: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        switch state {
        case .hidden:
            EmptyView()
        case .off(let partialCount):
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "hand.raised.fill").foregroundStyle(.blue)
                if compact {
                    Text(partialCount > 0
                         ? "Full Disk Access is off: Desktop, Documents, Downloads and app containers are skipped (\(partialCount) partial findings)."
                         : "Full Disk Access is off: Desktop, Documents, Downloads and app containers are skipped.")
                        .font(.callout)
                } else {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Desktop, Documents, Downloads and other apps' data were not scanned").font(.callout.bold())
                        Text(partialCount > 0
                             ? "macOS hid protected folders from \(partialCount) findings. Add SpaceAudit to Full Disk Access once to include them."
                             : "SpaceAudit skips them so macOS does not prompt on every scan. Add SpaceAudit to Full Disk Access once to include them.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                HStack(spacing: 6) {
                    Button(compact ? "Open Settings" : "Open Full Disk Access") {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
                    }.controlSize(.small)
                    if !compact {
                        Button("Show scanner") {
                            NSWorkspace.shared.activateFileViewerSelecting([cliURL])
                        }.controlSize(.small)
                    }
                    Button(action: onDismiss) { Image(systemName: "xmark") }
                        .buttonStyle(.plain).foregroundStyle(.secondary)
                }
            }
            .padding(compact ? 12 : 10)
            .background(Color.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: compact ? 10 : 8))
        case .grantedNeedsRescan(let scanning):
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "checkmark.shield.fill").foregroundStyle(.green)
                Text(scanning
                     ? "Full Disk Access is active. Scanning now to include Desktop, Documents, Downloads and app containers."
                     : "Full Disk Access is active. Run a scan to include Desktop, Documents, Downloads and app containers.")
                    .font(.callout)
                Spacer()
                if !scanning {
                    Button("Full scan", action: onRescan).controlSize(.small)
                }
                Button(action: onDismiss) { Image(systemName: "xmark") }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
            }
            .padding(compact ? 12 : 10)
            .background(Color.green.opacity(0.10), in: RoundedRectangle(cornerRadius: compact ? 10 : 8))
        }
    }
}

// MARK: - Main Content View

struct ContentView: View {
    @StateObject var scanner = Scanner()
    @State var route: SidebarRoute = .overview
    @State var category: String?
    @State var unblockedOnly = false
    @State var changedOnly = false
    @State var search = ""
    @State var selection = Set<Finding.ID>()
    @State var order = [KeyPathComparator(\Finding.levelRank), KeyPathComparator(\Finding.sizeKey, order: .reverse)]
    @State var copiedTag: String?
    @State var dismissedFDAGrant: Bool?

    var fdaBannerState: FDABannerState {
        FDABannerState.resolve(
            hasFDA: scanner.hasFullDiskAccess,
            noFullDisk: scanner.index.noFullDisk,
            partialCount: scanner.index.partialCount,
            scanRunning: scanner.runnerState.isRunning,
            dismissedForGrant: dismissedFDAGrant
        )
    }

    func filtered(for filter: SafetyFilter) -> [Finding] {
        let base = scanner.report?.findings ?? []
        let applyChanged = changedOnly && !scanner.liveChanges.isEmpty
        return base.filter { f in
            if !filter.matches(f.safety) { return false }
            if let c = category, f.category != c { return false }
            if unblockedOnly && !f.blockers.isEmpty { return false }
            if applyChanged && scanner.liveChanges[f.id] == nil { return false }
            if !search.isEmpty {
                let hay = f.title + " " + f.category + " " + f.paths.joined(separator: " ")
                if !hay.localizedCaseInsensitiveContains(search) { return false }
            }
            return true
        }.sorted(using: order)
    }

    func maxBytes(for filter: SafetyFilter) -> Int64 {
        scanner.index.maxBytesByLevel[filter.rawValue] ?? 1
    }

    var chosen: [Finding] {
        selection.compactMap { scanner.index.byID[$0] }
    }

    private func selectRoute(_ next: SidebarRoute) {
        if next != route {
            route = next
            category = nil
            search = ""
            selection.removeAll()
        }
    }

    private func reconcileSelectionAndFilters() {
        selection = selection.filter { scanner.index.byID[$0] != nil }
        if let c = category, !scanner.index.categories.contains(c) {
            category = nil
        }
        if scanner.liveChanges.isEmpty {
            changedOnly = false
        }
    }

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 190, ideal: 220)
        } content: {
            VStack(spacing: 0) {
                contentArea
                if scanner.runnerState.isBackground {
                    LiveScanBar(scanner: scanner)
                }
            }
        } detail: {
            detailArea
        }
        .toolbarRole(.editor)
        .toolbar {
            ToolbarItemGroup {
                Button { scanner.toggleLive() } label: {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(scanner.liveEnabled ? (scanner.runnerState.isRunning || scanner.liveRechecking ? Color.orange : Color.green) : Color.secondary.opacity(0.45))
                            .frame(width: 7, height: 7)
                        Text(scanner.liveStatusText).font(.callout)
                    }
                    .padding(.horizontal, 6).padding(.vertical, 2)
                }
                .help("Continuous live monitoring: watches file changes via FSEvents, updates disk space every 5s, and refreshes in low-priority mode while open. Click to pause or resume.")

                Divider()

                if scanner.runnerState.isRunning {
                    Button { scanner.cancel() } label: {
                        Label("Stop", systemImage: "stop.circle").labelStyle(.titleAndIcon)
                    }
                    .help("Stop the running scan")
                }

                Button { scanner.scan(quick: false, lowPriority: false) } label: {
                    Label("Full scan", systemImage: "arrow.clockwise").labelStyle(.titleAndIcon)
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])
                .help("Scan everything, including project folders, worktrees and duplicates (Cmd+Shift+R)")
                .disabled(scanner.runnerState.blocksUserStart)

                Button { scanner.scan(quick: true, lowPriority: false) } label: {
                    Label("Quick scan", systemImage: "hare").labelStyle(.titleAndIcon)
                }
                .keyboardShortcut("r", modifiers: .command)
                .help("Scan known caches and apps only (under a minute, Cmd+R)")
                .disabled(scanner.runnerState.blocksUserStart)

                Button { scanner.runRecheck() } label: {
                    Label("Recheck", systemImage: "checkmark.arrow.trianglehead.counterclockwise").labelStyle(.titleAndIcon)
                }
                .help("Measure again all items of the last full scan to see what your cleanup freed")
                .disabled(scanner.runnerState.blocksUserStart)

                Button { scanner.openHTML() } label: {
                    Label("HTML report", systemImage: "safari").labelStyle(.titleAndIcon)
                }
                .help("Open an HTML report instantly from the current scan")

                Menu {
                    Button("Open scheduled report (every 6 hours)") {
                        if FileManager.default.fileExists(atPath: Scanner.scheduledReport.path) {
                            NSWorkspace.shared.open(Scanner.scheduledReport)
                        } else {
                            scanner.error = "No scheduled report yet. Install the schedule with scripts/schedule.sh install 6."
                        }
                    }
                    Divider()
                    Button("Save HTML report...") { save("html", "spaceaudit-report.html") }
                    Button("Save Markdown report...") { save("md", "spaceaudit-report.md") }
                    Button("Save review script...") { save("script", "spaceaudit-review.sh") }
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up").labelStyle(.titleAndIcon)
                }
            }
        }
        .overlay {
            if scanner.runnerState.isForegroundBlocking {
                ZStack {
                    Rectangle().fill(.ultraThinMaterial).ignoresSafeArea()
                    Color.black.opacity(0.06).ignoresSafeArea()
                    ScanView(scanner: scanner, canHide: false)
                }.transition(.opacity)
            }
        }
        .sheet(item: Binding(
            get: { scanner.presentedSheet },
            set: { if $0 == nil { scanner.dismissSheet() } }
        )) { sheet in
            switch sheet {
            case .scanDetails:
                ScanView(scanner: scanner, canHide: true)
            case .recheck(let r):
                RecheckView(r: r) { scanner.recheckResult = nil }
            }
        }
        .alert("SpaceAudit", isPresented: Binding(get: { scanner.error != nil }, set: { if !$0 { scanner.error = nil } })) {
            Button("OK") {}
        } message: {
            Text(scanner.error ?? "")
        }
        .onChange(of: scanner.report?.generatedAt) { _, _ in
            reconcileSelectionAndFilters()
        }
        .onChange(of: scanner.liveChanges.isEmpty) { _, isEmpty in
            if isEmpty { changedOnly = false }
        }
        .onAppear {
            let args = CommandLine.arguments
            if let i = args.firstIndex(of: "--show"), i + 1 < args.count {
                route = SidebarRoute(cliArg: args[i + 1])
            }
            let hadCached = scanner.loadCachedState()
            scanner.startLiveMonitoring()
            if args.contains("--autorecheck") {
                scanner.runRecheck()
            } else if !hadCached {
                scanner.scan(quick: !args.contains("--autoscan-full"), lowPriority: false)
            } else if let rep = scanner.report {
                let age = Date().timeIntervalSince(rep.generatedAt)
                if age > 1800 || (scanner.hasFullDiskAccess && scanner.index.noFullDisk) {
                    let skipHistory = (scanner.diskHistory.last.map { Date().timeIntervalSince($0.at) } ?? 99999) < 1800
                    scanner.scan(quick: false, lowPriority: true, noHistory: skipHistory, auto: true)
                }
            }
        }
    }

    var sidebar: some View {
        List(selection: Binding<SidebarRoute?>(
            get: { route },
            set: { selectRoute($0 ?? .overview) }
        )) {
            Section("Report") {
                Label("Overview", systemImage: "chart.pie").tag(SidebarRoute.overview)
                HStack {
                    Label("Health & Macs", systemImage: "waveform.path.ecg")
                    Spacer()
                    let crit = scanner.fleetCriticalCount
                    let warn = scanner.fleetWarnCount
                    if crit > 0 {
                        Text("\(crit)").font(.caption2.bold()).monospacedDigit()
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .foregroundStyle(.white).background(Color.red, in: Capsule())
                    } else if warn > 0 {
                        Text("\(warn)").font(.caption2.bold()).monospacedDigit()
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .foregroundStyle(.white).background(Color.orange, in: Capsule())
                    } else if !scanner.allMachines.isEmpty {
                        Text("\(scanner.allMachines.count)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                }.tag(SidebarRoute.health)
                if let areas = scanner.report?.areas, !areas.isEmpty {
                    Label("Folders", systemImage: "folder.fill").tag(SidebarRoute.folders)
                }
            }
            Section("Recommendations") {
                ForEach(SafetyFilter.allCases, id: \.self) { f in
                    HStack {
                        Circle().fill(f == .all ? Color.secondary : color(f.rawValue)).frame(width: 8, height: 8)
                        Text(f.title)
                        Spacer()
                        Text("\(scanner.index.counts[f.rawValue] ?? 0)").foregroundStyle(.secondary).monospacedDigit()
                    }.tag(SidebarRoute.findings(f))
                }
            }
            if let invs = scanner.report?.inventories, !invs.isEmpty {
                Section("Inventory") {
                    ForEach(invs, id: \.key) { v in
                        HStack {
                            Image(systemName: [
                                "browsers": "globe",
                                "ai": "sparkles",
                                "languages": "chevron.left.forwardslash.chevron.right",
                                "downloads": "arrow.down.circle"
                            ][v.key] ?? "square.grid.2x2")
                            Text(v.title).lineLimit(1)
                            Spacer()
                            Text(human(v.bytes)).foregroundStyle(.secondary).font(.caption.monospacedDigit())
                        }.tag(SidebarRoute.inventory(v.key))
                    }
                }
            }
            if let facts = scanner.report?.facts, !facts.isEmpty {
                Section("Facts") {
                    ForEach(facts) { f in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(f.key).font(.caption).foregroundStyle(.secondary)
                            Text(f.value).font(.callout)
                        }.help(f.note ?? "")
                    }
                }
            }
        }
    }

    @ViewBuilder
    var contentArea: some View {
        switch route {
        case .inventory(let key):
            if let v = scanner.report?.inventories?.first(where: { $0.key == key }) {
                InventoryView(inv: v)
            } else {
                VStack(spacing: 10) {
                    Text("This inventory is not included in the current scan.").foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        case .folders:
            AreasView(
                areas: scanner.report?.areas ?? [],
                home: scanner.report?.home ?? scanner.homePath,
                unexplained: scanner.report?.unexplained ?? 0
            )
            .navigationSplitViewColumnWidth(min: 500, ideal: 660)
        case .health:
            HealthFleetView(
                machines: scanner.allMachines,
                refreshing: scanner.refreshingHealth,
                onRefresh: { scanner.refreshHealth() }
            )
            .navigationSplitViewColumnWidth(min: 560, ideal: 740)
        case .overview:
            if let r = scanner.report {
                OverviewView(
                    r: r,
                    index: scanner.index,
                    machines: scanner.allMachines,
                    refreshingHealth: scanner.refreshingHealth,
                    liveVolume: scanner.liveVolume,
                    sessionDelta: scanner.sessionDeltaBytes,
                    diskHistory: scanner.diskHistory,
                    liveChanges: Array(scanner.liveChanges.values).sorted { $0.updatedAt > $1.updatedAt },
                    cliURL: scanner.cli,
                    fdaBanner: fdaBannerState,
                    onRescan: { scanner.scan(quick: false, lowPriority: false) },
                    onRefreshHealth: { scanner.refreshHealth() },
                    onOpenHealth: { route = .health; selection = [] },
                    onDismissFDA: { dismissedFDAGrant = scanner.hasFullDiskAccess },
                    pick: { cat, filter in route = .findings(filter); category = cat; search = ""; selection = [] },
                    open: { f in route = .findings(.all); category = nil; search = ""; selection = [f.id] },
                    openWorktrees: { route = .findings(.all); category = "Developer tools"; search = "Git worktree"; selection = [] }
                )
                .navigationSplitViewColumnWidth(min: 540, ideal: 700)
            } else {
                VStack(spacing: 10) {
                    Text(scanner.runnerState.isRunning ? "Scanning..." : "No scan yet. Press Quick scan or Full scan.")
                        .foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        case .findings(let filter):
            findingsTableView(for: filter)
        }
    }

    func findingsTableView(for filter: SafetyFilter) -> some View {
        let rows = filtered(for: filter)
        let rowMax = maxBytes(for: filter)
        return VStack(spacing: 0) {
            header
            if fdaBannerState != .hidden {
                FDABannerView(
                    state: fdaBannerState,
                    cliURL: scanner.cli,
                    compact: false,
                    onRescan: { scanner.scan(quick: false, lowPriority: false) },
                    onDismiss: { dismissedFDAGrant = scanner.hasFullDiskAccess }
                )
                .padding(.horizontal, 12).padding(.bottom, 8)
            }
            filterBar(rows: rows)
            Table(rows, selection: $selection, sortOrder: $order) {
                TableColumn("Level", value: \.levelRank) { f in
                    HStack(spacing: 6) {
                        Circle().fill(color(f.safety)).frame(width: 7, height: 7)
                        Text(f.safety.capitalized)
                    }
                }.width(76)
                TableColumn("Size", value: \.sizeKey) { f in
                    HStack(spacing: 6) {
                        if let ch = scanner.liveChanges[f.id] {
                            if ch.status == "gone" || ch.now == 0 {
                                Text("CLEARED").font(.caption2.bold()).foregroundStyle(.green)
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .background(Color.green.opacity(0.14), in: Capsule())
                            } else {
                                Text(human(f.bytes)).monospacedDigit().frame(width: 64, alignment: .trailing)
                                Text(signedHuman(ch.delta)).font(.caption2.monospacedDigit())
                                    .foregroundStyle(ch.delta < 0 ? .green : .orange)
                            }
                        } else {
                            Text(human(f.bytes)).monospacedDigit().frame(width: 64, alignment: .trailing)
                            GeometryReader { g in
                                Capsule().fill(color(f.safety).opacity(0.5))
                                    .frame(width: max(2, g.size.width * Double(f.bytes) / Double(max(1, rowMax))), height: 4)
                                    .frame(maxHeight: .infinity)
                            }
                        }
                    }
                }.width(172)
                TableColumn("Recommendation", value: \.title) { f in
                    HStack(spacing: 5) {
                        if !f.blockers.isEmpty {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red).help(f.blockers[0])
                        }
                        if f.needsSudo == true {
                            Image(systemName: "lock.fill").foregroundStyle(.secondary).help("Needs sudo")
                        }
                        Text(f.title).lineLimit(1)
                    }
                    .contextMenu {
                        if !f.paths.isEmpty {
                            Button("Reveal in Finder") { revealExisting(f.paths) }
                        }
                        if !f.verify.isEmpty {
                            Button("Copy verify command") { copyToClipboard(f.verify) }
                        }
                        if f.actionable {
                            Button("Copy cleanup command") { copyToClipboard(f.commands) }
                        }
                        Divider()
                        Button("Recheck this item") { scanner.runLiveTargetedRecheck(ids: [f.id]) }
                            .disabled(scanner.liveRechecking || scanner.runnerState.isRunning)
                    }
                }
                TableColumn("Category", value: \.category) { f in
                    Text(f.category).foregroundStyle(.secondary).lineLimit(1)
                }.width(136)
                TableColumn("Modified", value: \.modifiedKey) { f in
                    if let d = f.modified {
                        Text(d.formatted(.relative(presentation: .numeric)))
                            .font(.caption).foregroundStyle(.secondary)
                            .help(d.formatted(date: .abbreviated, time: .shortened))
                    } else {
                        Text("-").foregroundStyle(.tertiary)
                    }
                }.width(92)
            }
            if !selection.isEmpty { planBar }
        }
        .searchable(text: $search, prompt: "Search title, category or path")
        .navigationSplitViewColumnWidth(min: 520, ideal: 680)
    }

    func filterBar(rows: [Finding]) -> some View {
        HStack(spacing: 10) {
            Menu {
                Button("All categories") { category = nil }
                Divider()
                ForEach(scanner.index.categories, id: \.self) { c in
                    Button(c) { category = c }
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "line.3.horizontal.decrease.circle")
                    Text(category ?? "All categories")
                }.font(.caption)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            Toggle("Unblocked only", isOn: $unblockedOnly)
                .toggleStyle(.checkbox).font(.caption)

            if !scanner.liveChanges.isEmpty {
                Toggle("Changed (\(scanner.liveChanges.count))", isOn: $changedOnly)
                    .toggleStyle(.checkbox).font(.caption)
            }

            Spacer()

            Text("\(rows.count) items · \(human(rows.reduce(0) { $0 + $1.bytes }))")
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12).padding(.vertical, 6)
        .background(Color.primary.opacity(0.025))
    }

    @ViewBuilder
    var detailArea: some View {
        if selection.count == 1, let id = selection.first, let f = scanner.index.byID[id] {
            DetailView(
                f: f,
                liveChange: scanner.liveChanges[f.id],
                rechecking: scanner.liveRechecking,
                canRecheck: !scanner.liveRechecking && !scanner.runnerState.isRunning,
                onRecheck: { scanner.runLiveTargetedRecheck(ids: [f.id]) },
                onError: { scanner.error = $0 }
            )
        } else if selection.count > 1 {
            VStack(spacing: 10) {
                Image(systemName: "checklist").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("\(selection.count) items · \(human(chosen.reduce(0) { $0 + $1.bytes }))").font(.title3.bold())
                Text("Use the plan bar to copy or save a plan. A plan runs only the verify commands.").foregroundStyle(.secondary).multilineTextAlignment(.center)
            }.padding()
        } else if case .inventory = route {
            VStack(spacing: 10) {
                Image(systemName: "list.bullet.indent").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("Open an item to see its folders").font(.title3)
                Text("Each part says what it holds and how safe it is to clear. The commands are in Recommendations.").foregroundStyle(.secondary).multilineTextAlignment(.center)
            }.padding()
        } else if route == .health {
            VStack(spacing: 10) {
                Image(systemName: "waveform.path.ecg").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("System health & connected Macs").font(.title3)
                Text("Monitors battery, NVMe SMART wear, SSD write rate, swap pressure, booted iOS Simulators and runaway processes across this Mac and online Tailscale macOS peers.").foregroundStyle(.secondary).multilineTextAlignment(.center)
                Text("Add extra SSH hosts in ~/Library/Application Support/spaceaudit/remotes.json.").font(.caption).foregroundStyle(.tertiary).multilineTextAlignment(.center)
            }.padding()
        } else if route == .folders {
            VStack(spacing: 10) {
                Image(systemName: "folder.fill").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("Browse disk usage by folder").font(.title3)
                Text("Click any folder tile or row to drill down, or reveal it in Finder.").foregroundStyle(.secondary).multilineTextAlignment(.center)
            }.padding()
        } else {
            VStack(spacing: 10) {
                Image(systemName: "internaldrive").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("Select a recommendation").font(.title3)
                Text("SpaceAudit never deletes anything. Verify each path and command yourself.").foregroundStyle(.secondary).multilineTextAlignment(.center)
            }.padding()
        }
    }

    var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let r = scanner.report {
                let avail = scanner.currentAvailableBytes
                let total = max(1, scanner.currentTotalBytes)
                let used = max(0, total - avail)
                let t = r.totals
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("\(human(avail)) free").font(.title2.bold()).foregroundStyle(freeSpaceColor(avail))
                    Text("of \(human(total))").foregroundStyle(.secondary)
                    if let lv = scanner.liveVolume, lv.purgeable >= 100_000_000 {
                        Text("(+\(human(lv.purgeable)) purgeable)").font(.caption).foregroundStyle(.secondary)
                    }
                    if abs(scanner.sessionDeltaBytes) >= 5_000_000 {
                        Text("\(signedHuman(scanner.sessionDeltaBytes)) session")
                            .font(.caption.bold())
                            .foregroundStyle(scanner.sessionDeltaBytes > 0 ? .green : .orange)
                    }
                    Text("· scanned \(r.generatedAt.formatted(.relative(presentation: .named)))").foregroundStyle(.secondary).font(.caption)
                    Spacer()
                    Text("safe \(human(t.safe))").foregroundStyle(color("safe"))
                    Text("review \(human(t.review))").foregroundStyle(color("review"))
                    Text("risky \(human(t.risky))").foregroundStyle(color("risky"))
                }.font(.callout.monospacedDigit())
                GeometryReader { g in
                    let denom = Double(max(1, used + avail))
                    let parts: [(Int64, Color)] = [
                        (max(0, used - t.safe - t.review - t.risky), Color.primary.opacity(0.22)),
                        (t.risky, color("risky")),
                        (t.review, color("review")),
                        (t.safe, color("safe")),
                        (avail, Color.primary.opacity(0.06))
                    ]
                    HStack(spacing: 2) {
                        ForEach(0..<parts.count, id: \.self) { i in
                            RoundedRectangle(cornerRadius: 2).fill(parts[i].1)
                                .frame(width: max(0, g.size.width * Double(parts[i].0) / denom - 2))
                        }
                    }
                }.frame(height: 8)
            } else {
                Text(scanner.runnerState.isRunning ? "Scanning..." : "No scan yet. Press Quick scan or Full scan.").foregroundStyle(.secondary)
            }
        }.padding(12)
    }

    var planBar: some View {
        HStack {
            Text("\(chosen.count) selected · \(human(chosen.reduce(0) { $0 + $1.bytes }))").bold().monospacedDigit()
            if chosen.contains(where: { !$0.blockers.isEmpty }) {
                Text("some are blocked").foregroundStyle(.red).font(.caption)
            }
            Spacer()
            Button(copiedTag == "verify" ? "Copied verify" : "Copy verify") {
                copyToClipboard(chosen.flatMap(\.verify))
                flashCopy("verify")
            }
            Button(copiedTag == "cmd" ? "Copied commands" : "Copy commands") {
                copyToClipboard(chosen.filter(\.actionable).flatMap(\.commands))
                flashCopy("cmd")
            }
            Button("Save plan...") {
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "spaceaudit-plan.sh"
                if panel.runModal() == .OK, let url = panel.url {
                    do {
                        guard let data = planText(chosen.filter(\.actionable)).data(using: .utf8) else { return }
                        try data.write(to: url)
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    } catch {
                        scanner.error = "Could not save plan: \(error.localizedDescription)"
                    }
                }
            }.buttonStyle(.borderedProminent)
            Button("Clear") { selection.removeAll() }
        }.padding(10).background(.bar)
    }

    private func flashCopy(_ tag: String) {
        copiedTag = tag
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
            if copiedTag == tag { copiedTag = nil }
        }
    }

    func save(_ kind: String, _ name: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        if panel.runModal() == .OK, let url = panel.url {
            scanner.export(kind, to: url)
        }
    }
}

// MARK: - Non-Blocking Live Scan Bar

struct LiveScanBar: View {
    @ObservedObject var scanner: Scanner

    var kind: RunKind { scanner.runnerState.active?.kind ?? .fullScan }

    var fraction: Double {
        let steps = max(1, scanner.event?.steps ?? kind.defaultSteps)
        let cur = scanner.event?.step ?? 0
        if scanner.event?.title == "Done" { return 1 }
        return min(0.98, max(0.03, Double(kind.isRecheck ? cur : max(0, cur - 1)) / Double(steps)))
    }

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 12) {
                ProgressView(value: fraction).frame(width: 90)
                VStack(alignment: .leading, spacing: 1) {
                    Text(scanner.stepTitles[scanner.event?.step ?? 0] ?? scanner.progress)
                        .font(.caption.weight(.medium)).lineLimit(1)
                    if !scanner.currentPath.isEmpty {
                        Text(scanner.currentPath)
                            .font(.caption2.monospaced()).foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle)
                    }
                }
                Spacer()
                if scanner.files > 0 {
                    Text("\(scanner.files.formatted()) files").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Button("Details") { scanner.setScanSheetOpen(true) }.controlSize(.small)
                Button("Cancel") { scanner.cancel() }.controlSize(.small)
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            .background(.bar)
        }
    }
}

// MARK: - Detail View

struct DetailView: View {
    let f: Finding
    let liveChange: LiveChange?
    let rechecking: Bool
    let canRecheck: Bool
    let onRecheck: () -> Void
    let onError: (String) -> Void

    @State private var showAllPaths = false
    @State private var expandedBlocks = Set<String>()
    @State private var copiedBlock: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center, spacing: 10) {
                    Text(f.safety.uppercased()).font(.caption.bold())
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(color(f.safety).opacity(0.15), in: RoundedRectangle(cornerRadius: 6))
                        .foregroundStyle(color(f.safety))
                    Text(human(f.bytes))
                        .font(.system(.title, design: .rounded).weight(.semibold)).monospacedDigit()
                    if let ch = liveChange {
                        Text(ch.status == "gone" || ch.now == 0 ? "CLEARED" : signedHuman(ch.delta))
                            .font(.caption.bold()).foregroundStyle(ch.delta <= 0 ? .green : .orange)
                            .padding(.horizontal, 7).padding(.vertical, 2)
                            .background((ch.delta <= 0 ? Color.green : Color.orange).opacity(0.14), in: Capsule())
                    }
                    Spacer()
                    if !f.paths.isEmpty {
                        Button {
                            onRecheck()
                        } label: {
                            Label(rechecking ? "Checking..." : "Recheck item", systemImage: "arrow.clockwise")
                        }
                        .controlSize(.small).disabled(!canRecheck)
                    }
                }

                Text(f.title).font(.title2.bold()).textSelection(.enabled)

                metadataStrip

                if !f.paths.isEmpty {
                    section("Paths (\(f.paths.count))") {
                        let shown = showAllPaths ? f.paths : Array(f.paths.prefix(10))
                        ForEach(Array(shown.enumerated()), id: \.offset) { _, p in
                            let exists = FileManager.default.fileExists(atPath: p)
                            HStack(spacing: 6) {
                                Text(p).font(.system(.callout, design: .monospaced))
                                    .foregroundStyle(exists ? .primary : .secondary)
                                    .strikethrough(!exists)
                                    .textSelection(.enabled)
                                if !exists {
                                    Text("missing").font(.caption2).foregroundStyle(.green)
                                        .padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Color.green.opacity(0.12), in: Capsule())
                                }
                            }
                        }
                        HStack(spacing: 10) {
                            Button("Reveal in Finder") {
                                revealExisting(Array(shown)) {
                                    onError("None of the listed paths exist on disk anymore.")
                                }
                            }
                            if f.paths.count > 10 {
                                Button(showAllPaths ? "Show fewer" : "Show all \(f.paths.count) paths") {
                                    showAllPaths.toggle()
                                }.buttonStyle(.link)
                            }
                        }
                    }
                }

                if !f.blockers.isEmpty { bullets("Blockers", f.blockers, .red) }
                bullets("Why", f.reasons, .primary)
                if !f.risks.isEmpty { bullets("Risks", f.risks, .orange) }
                codeBlock("verify", "1. Verify first", f.verify)
                codeBlock("cmd", "2. Command (run only after you verify)", f.commands)
                if let a = f.alternate, !a.isEmpty { codeBlock("alt", "Undo-friendly alternative", a) }
                if let r = f.restore, !r.isEmpty { section("How to get it back") { Text(r).textSelection(.enabled) } }
                if let n = f.notes, !n.isEmpty { bullets("Notes", n, .secondary) }
                Text("SpaceAudit did not run any of these commands. Read them, verify the paths yourself, then run them in Terminal if you choose.")
                    .font(.footnote).foregroundStyle(.secondary)
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    var metadataStrip: some View {
        HStack(spacing: 12) {
            Text("Confidence: \(f.confidence)")
            if let files = f.files, files > 0 {
                Text("· \(files.formatted()) files")
            }
            if let mod = f.modified {
                Text("· Modified \(mod.formatted(.relative(presentation: .named)))")
                    .help(mod.formatted(date: .abbreviated, time: .shortened))
            }
            if let used = f.lastUsed {
                Text("· Last used \(used.formatted(.relative(presentation: .named)))")
                    .help(f.lastUsedSource ?? used.formatted(date: .abbreviated, time: .shortened))
            }
        }
        .font(.caption).foregroundStyle(.secondary)
    }

    func section<C: View>(_ t: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(t).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            c()
        }
    }

    func bullets(_ t: String, _ xs: [String], _ c: Color) -> some View {
        section(t) {
            ForEach(Array(xs.enumerated()), id: \.offset) { _, x in
                HStack(alignment: .top) {
                    Text("•")
                    Text(x).foregroundStyle(c).textSelection(.enabled)
                }
            }
        }
    }

    func codeBlock(_ key: String, _ title: String, _ lines: [String]) -> some View {
        let isExpanded = expandedBlocks.contains(key)
        let displayed = isExpanded ? lines : Array(lines.prefix(20))
        return section(title) {
            if lines.isEmpty {
                Text("None").foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .top) {
                        Text(displayed.joined(separator: "\n"))
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button {
                            copyToClipboard(lines)
                            copiedBlock = key
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                                if copiedBlock == key { copiedBlock = nil }
                            }
                        } label: {
                            if copiedBlock == key {
                                Label("Copied", systemImage: "checkmark").font(.caption).foregroundStyle(.green)
                            } else {
                                Image(systemName: "doc.on.doc")
                            }
                        }
                        .buttonStyle(.borderless).help("Copy all lines")
                    }
                    .padding(12)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.07), lineWidth: 1))
                    if lines.count > 20 {
                        Button(isExpanded ? "Show fewer lines" : "Show all \(lines.count) lines") {
                            if isExpanded { expandedBlocks.remove(key) } else { expandedBlocks.insert(key) }
                        }.buttonStyle(.link).font(.caption)
                    }
                }
            }
        }
    }
}

// MARK: - Scan Progress View (Low-CPU GPU Ring)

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
            area.addLine(to: CGPoint(x: size.width, y: size.height))
            area.addLine(to: CGPoint(x: 0, y: size.height))
            area.closeSubpath()
            g.fill(area, with: .linearGradient(Gradient(colors: [Color.accentColor.opacity(0.14), .clear]), startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
            g.stroke(line, with: .color(.accentColor), lineWidth: 1.2)
        }
    }
}

// Uses GPU-driven continuous rotation instead of 30 FPS SwiftUI timeline redraws.
struct ProgressRing: View {
    let fraction: Double
    @Environment(\.accessibilityReduceMotion) private var still
    @State private var spinning = false

    var body: some View {
        let f = max(0.002, min(1, fraction))
        ZStack {
            Circle().stroke(Color.primary.opacity(0.07), lineWidth: 4)
            Circle().trim(from: 0, to: f)
                .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.easeOut(duration: 0.4), value: f)
            if !still {
                Circle().trim(from: 0, to: 0.18)
                    .stroke(Color.primary.opacity(0.15), style: StrokeStyle(lineWidth: 1.2, lineCap: .round))
                    .padding(12)
                    .rotationEffect(.degrees(spinning ? 360 : 0))
                    .onAppear {
                        withAnimation(.linear(duration: 4).repeatForever(autoreverses: false)) {
                            spinning = true
                        }
                    }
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

struct ScanView: View {
    @ObservedObject var scanner: Scanner
    let canHide: Bool
    @State private var shown = false

    var kind: RunKind { scanner.runnerState.active?.kind ?? .fullScan }
    var started: Date { scanner.runnerState.active?.started ?? Date() }
    var recheck: Bool { kind.isRecheck }
    var steps: Int { scanner.event?.steps ?? kind.defaultSteps }
    var current: Int { scanner.event?.step ?? 0 }
    var isDone: Bool { scanner.event?.title == "Done" }
    var stepFraction: Double { steps == 0 ? 0 : Double(recheck ? current : max(0, current - 1)) / Double(steps) }
    var history: [Double]? { recheck ? nil : scanner.stepDurations.flatMap { $0.count == steps ? $0 : nil } }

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
        let frac = fraction(at: now)
        return VStack(alignment: .leading, spacing: 22) {
            HStack(spacing: 26) {
                ZStack {
                    ProgressRing(fraction: frac)
                    VStack(spacing: 2) {
                        Text(recheck ? "\(current)/\(steps)" : "\(Int(frac * 100))%")
                            .font(.system(size: recheck ? 30 : 40, weight: .light, design: .rounded)).monospacedDigit()
                            .contentTransition(.numericText())
                        Text(recheck ? "items" : timeLeft(at: now)).font(.caption2).foregroundStyle(.secondary)
                    }
                }.frame(width: 136, height: 136)
                VStack(alignment: .leading, spacing: 6) {
                    Text(recheck ? "Rechecking the last full scan" : (kind.isQuick ? "Quick scan" : "Full scan")).font(.title2.weight(.semibold))
                    Text(recheck ? "Each item is measured again; the largest go first." : (scanner.stepTitles[current] ?? scanner.progress))
                        .foregroundStyle(.secondary)
                    Text(scanner.currentPath.isEmpty ? " " : scanner.currentPath)
                        .font(.caption.monospaced()).foregroundStyle(.tertiary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
            HStack(spacing: 0) {
                Metric(label: "Elapsed", value: clock(now.timeIntervalSince(started)))
                Metric(label: recheck ? "Checked" : "Findings", value: recheck ? "\(current)" : "\(scanner.event?.found ?? 0)")
                Metric(label: recheck ? "Freed" : "Reclaimable", value: human(scanner.event?.foundBytes ?? 0))
                Metric(label: "Files read", value: scanner.files.formatted())
                Metric(label: "Read rate", value: scanner.rate.last.map { "\(Int($0).formatted())/s" } ?? "-")
            }
            .padding(14).background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 10))
            if scanner.rate.count > 1 {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Files per second").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        if let mb = scanner.byteRate.last {
                            Text(human(Int64(mb)) + "/s").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        }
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
                if canHide {
                    Button("Hide") { scanner.setScanSheetOpen(false) }
                }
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
                Text(scanner.stepTitles[i] ?? "...").font(.callout.weight(isCurrent ? .semibold : .regular))
                    .foregroundStyle(complete || isCurrent ? .primary : .secondary).lineLimit(1)
                Spacer()
                if let n = found(in: i), n > 0 {
                    Text("+\(n)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Text(duration(of: i, now)).font(.caption.monospacedDigit()).foregroundStyle(.tertiary).frame(width: 52, alignment: .trailing)
            }
            if isCurrent, history != nil {
                GeometryReader { g in
                    Capsule().fill(Color.accentColor.opacity(0.6))
                        .frame(width: g.size.width * stepProgress(i, now), height: 2)
                        .animation(.linear(duration: 1), value: stepProgress(i, now))
                }.frame(height: 2).padding(.leading, 22)
            }
        }.padding(.vertical, 4)
    }
}

// MARK: - Treemap Layout & Overview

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
            for (k, a) in row.enumerated() {
                let h = CGFloat(a) / max(w, 0.001)
                out[i + k] = CGRect(x: r.minX, y: y, width: w, height: h)
                y += h
            }
            r = CGRect(x: r.minX + w, y: r.minY, width: max(0, r.width - w), height: r.height)
        } else {
            let h = CGFloat(s / Double(r.width)); var x = r.minX
            for (k, a) in row.enumerated() {
                let w = CGFloat(a) / max(h, 0.001)
                out[i + k] = CGRect(x: x, y: r.minY, width: w, height: h)
                x += w
            }
            r = CGRect(x: r.minX, y: r.minY + h, width: r.width, height: max(0, r.height - h))
        }
        i = j
    }
    return out
}

struct TreemapTile: View {
    let title: String
    let subtitle: String
    let detail: String?
    let tint: Color
    let size: CGSize
    let pick: () -> Void
    @State private var hover = false

    var body: some View {
        ZStack(alignment: .topLeading) {
            RoundedRectangle(cornerRadius: 6).fill(tint.opacity(hover ? 0.30 : 0.18))
            RoundedRectangle(cornerRadius: 6).stroke(tint.opacity(hover ? 0.7 : 0.3), lineWidth: 1)
            if size.width > 70 && size.height > 34 {
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.caption.weight(.semibold)).lineLimit(1)
                    Text(subtitle).font(.caption2.monospacedDigit()).foregroundStyle(.secondary)
                    if let d = detail, size.height > 62 {
                        Text(d).font(.caption2).foregroundStyle(.tertiary)
                    }
                }.padding(7)
            }
        }
        .frame(width: max(0, size.width), height: max(0, size.height))
        .contentShape(Rectangle())
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .onTapGesture(perform: pick)
        .help(detail.map { "\(title): \(subtitle), \($0)" } ?? "\(title): \(subtitle)")
    }
}

struct HistoryChart: View {
    let points: [HistoryPoint]

    var body: some View {
        let recent = Array(points.suffix(40))
        let vals = recent.map { Double($0.available) }
        let minV = vals.min() ?? 0
        let maxV = vals.max() ?? 1
        let span = max(maxV - minV, 1)
        let firstAvail = recent.first?.available ?? 0
        let lastAvail = recent.last?.available ?? 0
        let delta = lastAvail - firstAvail

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Free space: \(human(lastAvail)) now")
                    .font(.callout.weight(.medium)).monospacedDigit()
                if abs(delta) >= 5_000_000 {
                    Text("(\(signedHuman(delta)) across \(recent.count) scans)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(delta >= 0 ? .green : .orange)
                }
                Spacer()
                Text("Min \(human(Int64(minV))) · Max \(human(Int64(maxV)))")
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            Canvas { g, size in
                guard recent.count > 1 else { return }
                let dx = size.width / CGFloat(recent.count - 1)
                var line = Path()
                for (i, pt) in recent.enumerated() {
                    let norm = (Double(pt.available) - minV) / span
                    let y = size.height - 6 - CGFloat(norm) * max(1, size.height - 14)
                    let p = CGPoint(x: CGFloat(i) * dx, y: y)
                    if i == 0 { line.move(to: p) } else { line.addLine(to: p) }
                }
                var area = line
                area.addLine(to: CGPoint(x: size.width, y: size.height))
                area.addLine(to: CGPoint(x: 0, y: size.height))
                area.closeSubpath()
                let strokeColor = delta >= 0 ? Color(red: 0.20, green: 0.66, blue: 0.47) : Color.orange
                g.fill(area, with: .linearGradient(Gradient(colors: [strokeColor.opacity(0.20), .clear]), startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
                g.stroke(line, with: .color(strokeColor), lineWidth: 1.6)
            }
            .frame(height: 84)
            HStack {
                if let first = recent.first {
                    Text(first.at.formatted(date: .abbreviated, time: .shortened))
                }
                Spacer()
                if let last = recent.last {
                    Text(last.at.formatted(date: .abbreviated, time: .shortened))
                }
            }.font(.caption2).foregroundStyle(.tertiary)
        }
    }
}

struct OverviewView: View {
    let r: Report
    let index: ReportIndex
    let machines: [MachineHealth]
    let refreshingHealth: Bool
    let liveVolume: LiveVolume?
    let sessionDelta: Int64
    let diskHistory: [HistoryPoint]
    let liveChanges: [LiveChange]
    let cliURL: URL
    let fdaBanner: FDABannerState
    let onRescan: () -> Void
    let onRefreshHealth: () -> Void
    let onOpenHealth: () -> Void
    let onDismissFDA: () -> Void
    let pick: (String?, SafetyFilter) -> Void
    let open: (Finding) -> Void
    let openWorktrees: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                hero
                if fdaBanner != .hidden {
                    FDABannerView(
                        state: fdaBanner,
                        cliURL: cliURL,
                        compact: true,
                        onRescan: onRescan,
                        onDismiss: onDismissFDA
                    )
                }
                if !liveChanges.isEmpty {
                    card("Changed during this session", "Updated live as files changed on disk.") {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(liveChanges.prefix(6), id: \.id) { ch in
                                HStack {
                                    Text(ch.title).lineLimit(1)
                                    Spacer()
                                    if ch.status == "gone" || ch.now == 0 {
                                        Text("CLEARED (-\(human(ch.before)))").font(.caption.bold()).foregroundStyle(.green)
                                    } else {
                                        Text("\(human(ch.before)) -> \(human(ch.now)) (\(signedHuman(ch.delta)))")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(ch.delta < 0 ? .green : .orange)
                                    }
                                }
                            }
                        }
                    }
                }
                if !machines.isEmpty {
                    card("System health & connected Macs", "Battery, NVMe SMART, SSD write rate, swap, simulators and Tailscale peers.") {
                        fleetOverviewCard
                    }
                }
                card("Where the space can be freed", "Deduplicated findings by category, sized by bytes. Click a tile to list its items.") {
                    GeometryReader { g in
                        let bs = index.categoryBlocks
                        let rects = squarify(bs.map { Double($0.bytes) }, in: CGRect(origin: .zero, size: g.size))
                        ZStack(alignment: .topLeading) {
                            ForEach(Array(bs.enumerated()), id: \.element.id) { k, b in
                                let rc = rects[k].insetBy(dx: 2, dy: 2)
                                TreemapTile(
                                    title: b.id,
                                    subtitle: human(b.bytes),
                                    detail: "\(b.count) items",
                                    tint: color(b.level),
                                    size: rc.size
                                ) { pick(b.id == "Other" ? nil : b.id, .all) }
                                .position(x: rc.midX, y: rc.midY)
                            }
                        }
                    }.frame(height: 260)
                }
                HStack(alignment: .top, spacing: 18) {
                    card("Spotlight Search Privacy", "High-churn AI, cache and workspace folders excluded from Spotlight.") {
                        spotlightCard
                    }
                    card("Worktrees & build caches", "Shared stores, APFS clones and compiler caches across git worktrees.") {
                        worktreeCard
                    }
                }
                if diskHistory.count > 1 {
                    card("Disk history", "Free space across recent full scans.") {
                        HistoryChart(points: diskHistory)
                    }
                }
                HStack(alignment: .top, spacing: 18) {
                    card("Largest safe items", "Their tools rebuild them when needed.") { wins }
                    card("By level", "Click a level to list its items.") { levels }
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    var hero: some View {
        let avail = liveVolume?.available ?? r.volume.available
        let total = max(1, liveVolume?.total ?? r.volume.total)
        let used = max(0, total - avail)
        let t = r.totals
        let reclaim = index.reclaimTotal
        let other = max(0, used - reclaim)
        let denom = Double(max(1, used + avail))
        let parts: [(String, Int64, Color)] = [
            ("Other used", other, Color.primary.opacity(0.22)),
            ("Risky", t.risky, color("risky")),
            ("Review", t.review, color("review")),
            ("Safe", t.safe, color("safe")),
            ("Free", avail, Color.primary.opacity(0.06))
        ]
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 30) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Free now").font(.subheadline).foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(human(avail))
                            .font(.system(size: 34, weight: .semibold, design: .rounded)).monospacedDigit()
                            .foregroundStyle(freeSpaceColor(avail))
                        Text("of \(human(total))").foregroundStyle(.secondary)
                    }
                    if let lv = liveVolume, lv.purgeable >= 100_000_000 || abs(sessionDelta) >= 5_000_000 {
                        HStack(spacing: 10) {
                            if lv.purgeable >= 100_000_000 {
                                Text("+\(human(lv.purgeable)) purgeable").font(.caption).foregroundStyle(.secondary)
                            }
                            if abs(sessionDelta) >= 5_000_000 {
                                Text("\(signedHuman(sessionDelta)) this session")
                                    .font(.caption.bold())
                                    .foregroundStyle(sessionDelta > 0 ? .green : .orange)
                            }
                        }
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
                        RoundedRectangle(cornerRadius: 3).fill(parts[i].2)
                            .frame(width: max(0, g.size.width * Double(parts[i].1) / denom - 2))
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

    var fleetOverviewCard: some View {
        let crit = machines.reduce(0) { $0 + $1.criticalCount }
        let warn = machines.reduce(0) { $0 + $1.warnCount }
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("\(machines.count) \(machines.count == 1 ? "Mac" : "Macs") monitored")
                    .font(.callout.weight(.medium))
                if crit > 0 {
                    Text("\(crit) critical").font(.caption.bold())
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .foregroundStyle(.red).background(Color.red.opacity(0.14), in: Capsule())
                }
                if warn > 0 {
                    Text("\(warn) warning").font(.caption.bold())
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .foregroundStyle(.orange).background(Color.orange.opacity(0.14), in: Capsule())
                }
                if crit == 0 && warn == 0 {
                    Text("All healthy").font(.caption.bold())
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .foregroundStyle(.green).background(Color.green.opacity(0.14), in: Capsule())
                }
                Spacer()
                Button(refreshingHealth ? "Checking..." : "Refresh") { onRefreshHealth() }
                    .controlSize(.mini).disabled(refreshingHealth)
                Button("Open details") { onOpenHealth() }
                    .controlSize(.mini)
            }
            ForEach(machines) { m in
                Button { onOpenHealth() } label: {
                    HStack(alignment: .top, spacing: 10) {
                        Circle().fill(healthStatusColor(m.status)).frame(width: 8, height: 8).padding(.top, 5)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(m.name).font(.callout.weight(.medium)).lineLimit(1)
                                Text(m.source.uppercased()).font(.caption2.bold())
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .foregroundStyle(.secondary)
                                    .background(Color.primary.opacity(0.06), in: Capsule())
                                if let ip = m.tailscaleIp, !ip.isEmpty {
                                    Text(ip).font(.caption2.monospaced()).foregroundStyle(.tertiary)
                                }
                            }
                            if m.reachable {
                                Text(machineSummaryLine(m)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            } else {
                                Text(m.error ?? m.status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                            if let topAlert = m.alerts.first(where: { $0.severity != "info" }) {
                                Text("\(topAlert.severity.uppercased()): \(topAlert.title)\(topAlert.metric.map { " (\($0))" } ?? "")")
                                    .font(.caption)
                                    .foregroundStyle(topAlert.severity == "critical" ? .red : .orange)
                                    .lineLimit(1)
                            }
                        }
                        Spacer()
                        Text(m.status.capitalized).font(.caption.bold())
                            .foregroundStyle(healthStatusColor(m.status))
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }

    var spotlightCard: some View {
        let sp = index.spotlight
        return VStack(alignment: .leading, spacing: 10) {
            if !sp.hasData {
                Text("Run a scan to inspect Spotlight Search Privacy exclusions.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                HStack(spacing: 8) {
                    let isDisabled = sp.indexingStatus == "disabled"
                    let ok = isDisabled || !sp.needsAttention
                    Label(
                        isDisabled ? "Disabled" : (sp.needsAttention ? "Needs attention" : "Optimized"),
                        systemImage: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
                    )
                    .font(.caption.bold())
                    .foregroundStyle(ok ? .green : .orange)
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background((ok ? Color.green : Color.orange).opacity(0.14), in: Capsule())

                    if let ex = sp.exclusionsValue {
                        Text("\(ex) excluded").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if sp.needsAttention {
                        Button("Spotlight Settings") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.Spotlight-Settings.extension") {
                                NSWorkspace.shared.open(url)
                            }
                        }.controlSize(.mini)
                    }
                }

                if let f = sp.unexcluded {
                    Button { open(f) } label: {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "magnifyingglass.circle.fill").foregroundStyle(.orange).padding(.top, 2)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(f.title).font(.callout.weight(.medium)).lineLimit(2).multilineTextAlignment(.leading)
                                if let reason = f.reasons.first {
                                    Text(reason).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                }
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(human(f.bytes)).font(.callout.monospacedDigit())
                                Text("Review >").font(.caption2).foregroundStyle(.secondary)
                            }
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }

                if let f = sp.staleExclusions {
                    Button { open(f) } label: {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "list.bullet.rectangle").foregroundStyle(.orange).padding(.top, 2)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(f.title).font(.callout.weight(.medium)).lineLimit(2).multilineTextAlignment(.leading)
                                if let reason = f.reasons.first {
                                    Text(reason).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                }
                            }
                            Spacer()
                            Text("Review >").font(.caption2).foregroundStyle(.secondary)
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }

                if !sp.needsAttention && sp.indexingStatus != "disabled" {
                    Text("All detected AI, package cache and workspace roots are excluded from Spotlight.")
                        .font(.caption).foregroundStyle(.secondary)
                    if let note = sp.exclusionsNote, !note.isEmpty {
                        Text(note).font(.caption2).foregroundStyle(.tertiary)
                    }
                }
            }
        }
    }

    var worktreeCard: some View {
        let wt = index.worktrees
        return VStack(alignment: .leading, spacing: 10) {
            if !wt.hasData {
                Text(r.areas == nil
                     ? "Run a Full scan to inspect git worktrees and build cache sharing."
                     : "No Node, Rust, Go or git worktree setup detected.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                ForEach(wt.ecosystems) { eco in
                    if let f = eco.finding {
                        Button { open(f) } label: {
                            HStack(alignment: .top, spacing: 8) {
                                Circle().fill(eco.isWarning ? Color.red : Color.orange).frame(width: 8, height: 8).padding(.top, 5)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(eco.name).font(.callout.weight(.medium))
                                        Text(eco.status).font(.caption).foregroundStyle(eco.isWarning ? .red : .orange)
                                    }
                                    if let d = eco.detail {
                                        Text(d).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                    }
                                }
                                Spacer()
                                VStack(alignment: .trailing, spacing: 2) {
                                    if eco.bytes > 0 {
                                        Text(human(eco.bytes)).font(.callout.monospacedDigit())
                                    }
                                    Text("Fix >").font(.caption2).foregroundStyle(.secondary)
                                }
                            }.contentShape(Rectangle())
                        }.buttonStyle(.plain)
                    } else {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).padding(.top, 2)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(eco.name).font(.callout.weight(.medium))
                                Text(eco.status).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text("Optimized").font(.caption2.bold()).foregroundStyle(.green)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(Color.green.opacity(0.14), in: Capsule())
                        }
                    }
                }

                if wt.worktreeCount > 0 {
                    Divider()
                    Button { openWorktrees() } label: {
                        HStack {
                            Image(systemName: "arrow.triangle.branch").foregroundStyle(.secondary)
                            Text("\(wt.worktreeCount) git \(wt.worktreeCount == 1 ? "worktree" : "worktrees")")
                                .font(.callout.weight(.medium))
                            if wt.safeWorktreeCount > 0 {
                                Text("(\(wt.safeWorktreeCount) safe to remove)").font(.caption).foregroundStyle(.green)
                            }
                            Spacer()
                            Text(human(wt.worktreeBytes)).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                            Text(">").font(.caption).foregroundStyle(.tertiary)
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                } else if r.areas == nil {
                    Text("Run a Full scan to measure per-worktree disk usage.")
                        .font(.caption).foregroundStyle(.tertiary)
                }
            }
        }
    }

    var wins: some View {
        let top = index.topSafe
        let mx = Double(max(1, top.first?.bytes ?? 1))
        return VStack(alignment: .leading, spacing: 10) {
            if top.isEmpty { Text("No safe items in this scan.").foregroundStyle(.secondary) }
            ForEach(top) { f in
                Button { open(f) } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(f.title).lineLimit(1)
                            Spacer()
                            Text(human(f.bytes)).monospacedDigit().foregroundStyle(.secondary)
                        }.font(.callout)
                        GeometryReader { g in
                            Capsule().fill(color("safe").opacity(0.55))
                                .frame(width: max(3, g.size.width * Double(f.bytes) / mx))
                        }.frame(height: 3)
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }

    var levels: some View {
        let rows: [(SafetyFilter, Int64, String)] = [
            (.safe, r.totals.safe, "Rebuilt by its tool when needed"),
            (.review, r.totals.review, "Check it before you clear it"),
            (.risky, r.totals.risky, "May hold data you need"),
            (.keep, r.totals.keep, "Listed for information only")
        ]
        return VStack(alignment: .leading, spacing: 12) {
            ForEach(rows, id: \.0) { filter, totalBytes, note in
                Button { pick(nil, filter) } label: {
                    HStack(alignment: .top, spacing: 10) {
                        Circle().fill(color(filter.rawValue)).frame(width: 8, height: 8).padding(.top, 5)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(filter.title).font(.callout.weight(.medium))
                            Text(note).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 1) {
                            Text(human(totalBytes)).font(.callout).monospacedDigit()
                            Text("\(index.counts[filter.rawValue] ?? 0) items").font(.caption).foregroundStyle(.secondary)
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

// MARK: - System Health & Connected Macs

func healthStatusColor(_ status: String) -> Color {
    switch status {
    case "critical": return .red
    case "warn", "unreachable": return .orange
    case "ok": return .green
    default: return .secondary
    }
}

func machineSummaryLine(_ m: MachineHealth) -> String {
    var parts: [String] = []
    if let tot = m.disk.containerTotalBytes, tot > 0 {
        let freeB = m.disk.containerFreeBytes ?? 0
        let pct = m.disk.containerFreePct ?? 0
        parts.append("SSD \(human(freeB)) (\(String(format: "%.1f", pct))%) free")
    }
    if let w = m.disk.writeGBPerDay, w > 0 {
        parts.append("\(Int(w.rounded())) GB/d writes")
    }
    if let sw = m.memory.swapUsedBytes, sw > 0 {
        parts.append("swap \(human(sw))")
    }
    if let b = m.battery, b.installed {
        parts.append("batt \(b.maxCapacityPct ?? 0)% (\(b.cycleCount ?? 0) cyc)")
    }
    if let sims = m.runtime.simulators?.bootedCount, sims > 0 {
        parts.append("\(sims) booted sim")
    }
    return parts.joined(separator: " · ")
}

struct HealthFleetView: View {
    let machines: [MachineHealth]
    let refreshing: Bool
    let onRefresh: () -> Void
    @State private var copiedID: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("System health & connected Macs").font(.title2.bold())
                        let crit = machines.reduce(0) { $0 + $1.criticalCount }
                        let warn = machines.reduce(0) { $0 + $1.warnCount }
                        Text("\(machines.count) \(machines.count == 1 ? "Mac" : "Macs") · \(crit) critical · \(warn) warning")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button { onRefresh() } label: {
                        HStack(spacing: 6) {
                            if refreshing { ProgressView().controlSize(.small) }
                            else { Image(systemName: "arrow.clockwise") }
                            Text(refreshing ? "Checking Macs..." : "Refresh health")
                        }
                    }
                    .disabled(refreshing)
                }

                if machines.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(refreshing ? "Probing local Mac and Tailscale macOS peers..." : "No health telemetry loaded yet.")
                            .foregroundStyle(.secondary)
                    }
                    .padding(18).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 12))
                } else {
                    ForEach(machines) { m in
                        machineCard(m)
                    }
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    func machineCard(_ m: MachineHealth) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(m.name).font(.headline)
                        Text(m.source.uppercased()).font(.caption2.bold())
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .foregroundStyle(.secondary)
                            .background(Color.primary.opacity(0.07), in: Capsule())
                        if let addr = m.address, !addr.isEmpty {
                            Text(addr).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                    let meta = [m.model, m.macos.map { "macOS \($0)" }, m.tailscaleDns]
                        .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                    if !meta.isEmpty {
                        Text(meta).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Text(m.status.uppercased()).font(.caption.bold())
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .foregroundStyle(healthStatusColor(m.status))
                    .background(healthStatusColor(m.status).opacity(0.14), in: Capsule())
            }

            if m.reachable {
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                    statTile("SSD & SMART", ssdPrimary(m), ssdDetail(m))
                    statTile("Memory & Swap", memPrimary(m), memDetail(m))
                    statTile("Battery", battPrimary(m), battDetail(m))
                    statTile("Runtime", runtimePrimary(m), runtimeDetail(m))
                }
            } else if let err = m.error, !err.isEmpty {
                Text(err).font(.caption).foregroundStyle(.secondary)
            }

            if m.alerts.isEmpty {
                Label("No health flags on this Mac.", systemImage: "checkmark.circle.fill")
                    .font(.callout).foregroundStyle(.green)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(m.alerts) { a in
                        alertRow(a)
                    }
                }
            }
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08), lineWidth: 1))
    }

    func statTile(_ label: String, _ value: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.callout.weight(.semibold)).monospacedDigit()
            Text(detail).font(.caption2).foregroundStyle(.secondary).lineLimit(2)
        }
        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
    }

    func alertRow(_ a: HealthAlert) -> some View {
        let tint: Color = a.severity == "critical" ? .red : (a.severity == "warn" ? .orange : .blue)
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(a.severity.uppercased()).font(.caption2.bold())
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .foregroundStyle(tint).background(tint.opacity(0.14), in: Capsule())
                Text(a.title).font(.callout.weight(.medium))
                Spacer()
                if let met = a.metric, !met.isEmpty {
                    Text(met).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            Text(a.detail).font(.caption).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                if let v = a.verify?.first, !v.isEmpty {
                    Button(copiedID == a.id + ":v" ? "Copied verify" : "Copy verify") {
                        copyText(v, tag: a.id + ":v")
                    }.controlSize(.mini)
                }
                if let cmd = a.commands?.first, !cmd.isEmpty {
                    Button(copiedID == a.id + ":c" ? "Copied command" : "Copy action") {
                        copyText(cmd, tag: a.id + ":c")
                    }.controlSize(.mini)
                }
            }
        }
        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(tint.opacity(0.18), lineWidth: 1))
    }

    func copyText(_ text: String, tag: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedID = tag
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
            if copiedID == tag { copiedID = nil }
        }
    }

    func ssdPrimary(_ m: MachineHealth) -> String {
        guard let tot = m.disk.containerTotalBytes, tot > 0 else { return "n/a" }
        return "\(human(m.disk.containerFreeBytes ?? 0)) (\(String(format: "%.1f", m.disk.containerFreePct ?? 0))%) free"
    }

    func ssdDetail(_ m: MachineHealth) -> String {
        var xs: [String] = []
        if let st = m.disk.smartStatus, !st.isEmpty { xs.append("SMART \(st)") }
        if let w = m.disk.percentageUsed, w >= 0 { xs.append("\(w)% wear") }
        if let tb = m.disk.totalWrittenTB, tb > 0 { xs.append(String(format: "%.1f TBW", tb)) }
        if let r = m.disk.writeGBPerDay, r > 0 { xs.append("\(Int(r.rounded())) GB/d writes") }
        if let pb = m.disk.prebootBytes, pb >= 1_073_741_824 { xs.append("Preboot \(human(pb))") }
        return xs.isEmpty ? "No SMART telemetry" : xs.joined(separator: " · ")
    }

    func memPrimary(_ m: MachineHealth) -> String {
        guard let tot = m.memory.totalBytes, tot > 0 else { return "n/a" }
        return "\(human(m.memory.swapUsedBytes ?? 0)) swap · \(m.memory.freePct ?? 0)% free"
    }

    func memDetail(_ m: MachineHealth) -> String {
        var xs: [String] = []
        if let tot = m.memory.totalBytes, tot > 0 { xs.append("\(human(tot)) RAM") }
        if let so = m.memory.swapoutsGBPerDay, so > 0 { xs.append("\(Int(so.rounded())) GB/d swapouts") }
        if let l15 = m.memory.load15, l15 > 0 { xs.append(String(format: "load %.1f", l15)) }
        return xs.joined(separator: " · ")
    }

    func battPrimary(_ m: MachineHealth) -> String {
        guard let b = m.battery, b.installed else { return "Desktop (AC)" }
        return "\(b.maxCapacityPct ?? 0)% (\(b.condition ?? "OK")) · \(b.cycleCount ?? 0) cyc"
    }

    func battDetail(_ m: MachineHealth) -> String {
        guard let b = m.battery, b.installed else { return "No internal battery" }
        var xs: [String] = []
        if let t = b.tempC, t > 0 { xs.append(String(format: "%.1f C", t)) }
        if let hs = b.highSocPct, hs > 0 { xs.append(String(format: "%.1f%% @ 95-100%%", hs)) }
        if b.limiterEnabled == true {
            xs.append("\(b.limiterTool ?? "limit") \(b.limiterUpperPct ?? 80)%")
        } else {
            xs.append("no charge limit")
        }
        if let w = b.systemPowerInW, w > 0 { xs.append(String(format: "%.1f W", w)) }
        return xs.joined(separator: " · ")
    }

    func runtimePrimary(_ m: MachineHealth) -> String {
        String(format: "Up %.1f days", m.runtime.uptimeDays ?? 0)
    }

    func runtimeDetail(_ m: MachineHealth) -> String {
        let sims = m.runtime.simulators?.bootedCount ?? 0
        let simStr = sims > 0 ? "\(sims) booted sim (\(human(m.runtime.simulators?.totalRss ?? 0)))" : "0 booted sims"
        let orphans = m.runtime.orphanProcs?.count ?? 0
        return "\(simStr) · \(orphans) runaway proc"
    }
}

// MARK: - Folders (Space Map Drill-Down)

struct AreasView: View {
    let areas: [Area]
    let home: String
    let unexplained: Int64
    @State private var stack: [Area] = []

    var currentItems: [Area] {
        let raw = stack.last?.children ?? areas
        return raw.filter { $0.bytes > 0 }.sorted { $0.bytes > $1.bytes }
    }

    var currentTotal: Int64 {
        stack.last?.bytes ?? currentItems.reduce(0) { $0 + $1.bytes }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 6) {
                    Button("Top folders") { stack = [] }.buttonStyle(.link)
                    ForEach(Array(stack.enumerated()), id: \.element.id) { idx, a in
                        Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary)
                        Button(prettyPath(a.path, home: home)) {
                            stack = Array(stack.prefix(idx + 1))
                        }.buttonStyle(.link)
                    }
                    Spacer()
                    Text(human(currentTotal)).font(.headline.monospacedDigit())
                }

                if stack.isEmpty && unexplained > 1_000_000_000 {
                    Text("\(human(unexplained)) on disk is outside these folders (system files, APFS snapshots, or folders skipped without Full Disk Access).")
                        .font(.caption).foregroundStyle(.secondary)
                }

                if !currentItems.isEmpty {
                    let top = Array(currentItems.prefix(16))
                    GeometryReader { g in
                        let rects = squarify(top.map { Double($0.bytes) }, in: CGRect(origin: .zero, size: g.size))
                        ZStack(alignment: .topLeading) {
                            ForEach(Array(top.enumerated()), id: \.element.id) { k, a in
                                let rc = rects[k].insetBy(dx: 2, dy: 2)
                                let hasKids = !(a.children ?? []).isEmpty
                                TreemapTile(
                                    title: URL(fileURLWithPath: a.path).lastPathComponent,
                                    subtitle: human(a.bytes),
                                    detail: hasKids ? "\((a.children ?? []).count) subfolders" : nil,
                                    tint: hasKids ? .accentColor : .secondary,
                                    size: rc.size
                                ) {
                                    if hasKids { stack.append(a) }
                                    else { revealExisting([a.path]) }
                                }
                                .position(x: rc.midX, y: rc.midY)
                            }
                        }
                    }.frame(height: 240)

                    let mx = Double(max(1, currentItems.first?.bytes ?? 1))
                    VStack(spacing: 0) {
                        ForEach(currentItems) { a in
                            let hasKids = !(a.children ?? []).isEmpty
                            HStack(spacing: 10) {
                                Image(systemName: hasKids ? "folder.fill" : "folder")
                                    .foregroundStyle(hasKids ? Color.accentColor : Color.secondary)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(prettyPath(a.path, home: home)).font(.callout).lineLimit(1)
                                    GeometryReader { g in
                                        Capsule().fill(Color.accentColor.opacity(0.45))
                                            .frame(width: max(3, g.size.width * Double(a.bytes) / mx), height: 4)
                                    }.frame(height: 4)
                                }
                                Spacer()
                                if let d = a.denied, d > 0 {
                                    Text("\(d) denied").font(.caption2).foregroundStyle(.orange)
                                }
                                Text(human(a.bytes)).font(.callout.monospacedDigit()).frame(width: 74, alignment: .trailing)
                                Button {
                                    revealExisting([a.path])
                                } label: {
                                    Image(systemName: "folder.badge.questionmark")
                                }.buttonStyle(.borderless).help("Reveal in Finder")
                            }
                            .padding(.vertical, 8).padding(.horizontal, 10)
                            .contentShape(Rectangle())
                            .onTapGesture {
                                if hasKids { stack.append(a) }
                            }
                            Divider()
                        }
                    }
                    .background(Color.primary.opacity(0.025), in: RoundedRectangle(cornerRadius: 10))
                } else {
                    Text("No folder data available. Run a Full scan to populate folder usage.").foregroundStyle(.secondary)
                }
            }.padding(24)
        }
        .navigationTitle("Folders")
    }
}

// MARK: - Inventory View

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
                if let path = p.path, FileManager.default.fileExists(atPath: path) {
                    Button { revealExisting([path]) } label: {
                        Image(systemName: "arrow.right.circle").foregroundStyle(.secondary)
                    }.buttonStyle(.borderless).help("Reveal in Finder")
                }
            }
            if let ex = p.explain, !ex.isEmpty {
                Text(ex).font(.caption).foregroundStyle(.secondary).padding(.leading, 16)
            }
            ForEach(Array((p.top ?? []).enumerated()), id: \.offset) { _, t in
                Text("· " + t).font(.caption.monospaced()).foregroundStyle(.secondary).padding(.leading, 16)
            }
        }.padding(.vertical, 2)
    }

    func bar(_ parts: [Part], _ total: Int64) -> some View {
        let nonZero = parts.filter { $0.bytes > 0 }
        return GeometryReader { g in
            HStack(spacing: 0) {
                ForEach(Array(nonZero.enumerated()), id: \.offset) { _, p in
                    Rectangle().fill(tint(p.safety))
                        .frame(width: g.size.width * Double(p.bytes) / Double(max(1, total)))
                }
            }.clipShape(Capsule())
        }.frame(height: 7)
    }

    var body: some View {
        List {
            Section {
                Text(inv.intro).foregroundStyle(.secondary)
                HStack(spacing: 14) {
                    ForEach([("safe", "rebuilds itself"), ("review", "has a cost"), ("risky", "can hold your data"), ("keep", "manage in the app")], id: \.0) { k in
                        HStack(spacing: 4) {
                            Circle().fill(tint(k.0)).frame(width: 8, height: 8)
                            Text(k.1).font(.caption)
                        }
                    }
                }
            }
            ForEach(inv.items) { it in
                let all = (it.parts ?? []) + (it.groups ?? []).flatMap(\.parts)
                DisclosureGroup {
                    ForEach(Array((it.notes ?? []).enumerated()), id: \.offset) { _, n in
                        Text(n).font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(it.groups ?? []) { g in
                        DisclosureGroup {
                            ForEach(g.parts.filter { $0.bytes > 0 }) { partRow($0) }
                        } label: {
                            HStack {
                                Image(systemName: "person.crop.circle")
                                Text(g.name).bold()
                                Text(g.note ?? "").font(.caption).foregroundStyle(.secondary)
                                Spacer()
                                Text(human(g.bytes)).monospacedDigit()
                            }
                        }
                    }
                    ForEach((it.parts ?? []).filter { $0.bytes > 0 }) { partRow($0) }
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
        .navigationSplitViewColumnWidth(min: 480, ideal: 660)
    }
}

// MARK: - Recheck Modal

struct RecheckView: View {
    let r: RecheckReport
    let close: () -> Void
    func tint(_ s: String) -> Color { ["gone": .green, "partly gone": .green, "smaller": .green, "larger": .orange][s] ?? .secondary }
    func rank(_ s: String) -> Int { ["gone": 0, "partly gone": 0, "smaller": 0, "larger": 1, "unchanged": 2][s] ?? 3 }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Recheck").font(.title.bold())
            Text("Compared with the full scan of \(r.baseScanAt.formatted(date: .abbreviated, time: .shortened)).").foregroundStyle(.secondary)
            HStack(spacing: 28) {
                VStack(alignment: .leading) {
                    Text("Freed by these items").font(.caption).foregroundStyle(.secondary)
                    Text(human(r.freed)).font(.title2.bold()).foregroundStyle(.green)
                }
                VStack(alignment: .leading) {
                    Text("Free space then").font(.caption).foregroundStyle(.secondary)
                    Text(human(r.volumeBefore.available)).font(.title2.bold())
                }
                VStack(alignment: .leading) {
                    Text("Free space now").font(.caption).foregroundStyle(.secondary)
                    Text(human(r.volumeNow.available)).font(.title2.bold())
                }
            }
            Table(r.items.sorted { (rank($0.status), -($0.before - $0.now)) < (rank($1.status), -($1.before - $1.now)) }) {
                TableColumn("Status") { i in
                    Text(i.status.uppercased()).font(.caption.bold()).foregroundStyle(tint(i.status))
                }.width(100)
                TableColumn("Before") { i in
                    Text(human(i.before)).monospacedDigit()
                }.width(80)
                TableColumn("Now") { i in
                    Text(i.status == "not checked" ? "-" : human(i.now))
                        .monospacedDigit()
                        .foregroundStyle(i.status == "not checked" ? .secondary : .primary)
                }.width(80)
                TableColumn("Item") { i in
                    Text(i.title).lineLimit(1).help(i.note ?? "")
                }
            }.frame(minHeight: 320)
            Text("Free space can take some minutes to change: snapshots and programs that hold deleted files keep the blocks until they let go.")
                .font(.caption).foregroundStyle(.secondary)
            HStack { Spacer(); Button("Done", action: close).keyboardShortcut(.defaultAction) }
        }.padding(24).frame(width: 760, height: 560)
    }
}

@main
struct SpaceAuditApp: App {
    var body: some Scene {
        WindowGroup("SpaceAudit") {
            ContentView().frame(minWidth: 1020, minHeight: 640)
        }
    }
}
