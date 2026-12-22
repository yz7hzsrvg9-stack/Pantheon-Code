import Foundation
import CryptoKit
import CoreFoundation

enum PharosContract {
    enum Invalid: LocalizedError {
        case document, binding
        var errorDescription: String? { self == .document ? "The request or report is malformed or unsupported." : "The request, report or selected input does not match its issued binding." }
    }
    private static let cap = 16 * 1024 * 1024
    private static let operation = "KEXT_FUNCTION_DECOMPILATION"
    private static func exact(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    // JSONSerialization validates syntax; this second pass prevents its duplicate-key overwrite.
    private struct KeyScanner {
        let bytes: [UInt8]
        var p = 0
        mutating func whitespace() { while p < bytes.count && [9, 10, 13, 32].contains(bytes[p]) { p += 1 } }
        mutating func string() throws -> String {
            guard p < bytes.count && bytes[p] == 34 else { throw Invalid.document }
            let start = p; p += 1
            while p < bytes.count {
                if bytes[p] == 92 { p += 2; continue }
                if bytes[p] == 34 {
                    p += 1
                    var wrapper = Data([91]); wrapper.append(contentsOf: bytes[start..<p]); wrapper.append(93)
                    guard let a = try JSONSerialization.jsonObject(with: wrapper) as? [String], a.count == 1 else { throw Invalid.document }
                    return a[0]
                }
                p += 1
            }
            throw Invalid.document
        }
        mutating func value(_ depth: Int) throws {
            guard depth <= 96 else { throw Invalid.document }
            whitespace(); guard p < bytes.count else { throw Invalid.document }
            if bytes[p] == 123 {
                guard depth < 96 else { throw Invalid.document }
                p += 1; whitespace(); var keys = Set<String>()
                if p < bytes.count && bytes[p] == 125 { p += 1; return }
                while true {
                    whitespace(); let key = try string(); guard keys.insert(key).inserted else { throw Invalid.document }
                    whitespace(); guard p < bytes.count && bytes[p] == 58 else { throw Invalid.document }; p += 1
                    try value(depth + 1); whitespace(); guard p < bytes.count else { throw Invalid.document }
                    if bytes[p] == 125 { p += 1; return }; guard bytes[p] == 44 else { throw Invalid.document }; p += 1
                }
            }
            if bytes[p] == 91 {
                guard depth < 96 else { throw Invalid.document }
                p += 1; whitespace(); if p < bytes.count && bytes[p] == 93 { p += 1; return }
                while true {
                    try value(depth + 1); whitespace(); guard p < bytes.count else { throw Invalid.document }
                    if bytes[p] == 93 { p += 1; return }; guard bytes[p] == 44 else { throw Invalid.document }; p += 1
                }
            }
            if bytes[p] == 34 { _ = try string(); return }
            let start = p
            while p < bytes.count && ![9, 10, 13, 32, 44, 93, 125].contains(bytes[p]) { p += 1 }
            guard p > start else { throw Invalid.document }
        }
    }
    private static func document(_ data: Data, maximumBytes: Int = cap) throws -> [String: Any] {
        guard data.count <= maximumBytes, !data.starts(with: [0xef, 0xbb, 0xbf]), String(data: data, encoding: .utf8) != nil,
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Invalid.document }
        var scanner = KeyScanner(bytes: [UInt8](data)); try scanner.value(0); scanner.whitespace()
        guard scanner.p == data.count else { throw Invalid.document }
        return root
    }
    static func parseStrictObject(_ data: Data, maximumBytes: Int = cap) throws -> [String: Any] { try document(data, maximumBytes: maximumBytes) }
    private static func object(_ value: Any?, _ keys: Set<String>) throws -> [String: Any] {
        guard let value = value as? [String: Any], Set(value.keys) == keys else { throw Invalid.document }; return value
    }
    private static func string(_ value: Any?, nonempty: Bool = false) throws -> String {
        guard let s = value as? String, !nonempty || !s.isEmpty else { throw Invalid.document }; return s
    }
    private static func integer(_ value: Any?, minimum: UInt64, maximum: UInt64) throws -> UInt64 {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
              !["f", "d"].contains(String(cString: n.objCType)), n.int64Value >= 0 else { throw Invalid.document }
        let x = n.uint64Value; guard x >= minimum && x <= maximum else { throw Invalid.document }; return x
    }
    private static func hash(_ value: Any?) throws -> String {
        let s = try string(value); guard s.count == 64 && s.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw Invalid.document }; return s
    }
    private static func hex(_ s: String, digits: Int) -> Bool {
        guard s.hasPrefix("0x") else { return false }; let rest = s.dropFirst(2)
        return !rest.isEmpty && rest.count <= digits && (rest == "0" || rest.first != "0") && rest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    private static func selector(_ raw: Any?, digits: Int = 8) throws -> [String: String] {
        let o = try object(raw, ["kind", "symbol", "linked_va", "segment", "section", "section_offset"])
        var s = [String: String](); for (k, v) in o { s[k] = try string(v) }
        switch s["kind"]! {
        case "SYMBOL": guard !s["symbol"]!.isEmpty, ["linked_va", "segment", "section", "section_offset"].allSatisfy({s[$0]!.isEmpty}) else { throw Invalid.document }
        case "LINKED_VA": guard hex(s["linked_va"]!, digits: digits), ["symbol", "segment", "section", "section_offset"].allSatisfy({s[$0]!.isEmpty}) else { throw Invalid.document }
        case "SECTION_OFFSET": guard !s["section"]!.isEmpty, hex(s["section_offset"]!, digits: digits), s["symbol"]!.isEmpty, s["linked_va"]!.isEmpty else { throw Invalid.document }
        default: throw Invalid.document
        }; return s
    }
    static func validate(request: Data, result: Data) throws {
        let req = try document(request), res = try document(result)
        let common: Set<String> = ["schema_version", "operation", "acquisition_packet_id", "evidence_request_id", "contract_set_id", "profile_id"]
        guard Set(req.keys) == common.union(["specimen_label", "source", "functions"]), Set(res.keys) == common.union(["request_sha256", "input", "engine", "analysis_host", "results"]) else { throw Invalid.document }
        let profile = try string(req["profile_id"])
        let pef = PharosPEF.Architecture.from(profile: profile)
        let architecture = MachOArchitectures.Architecture.from(profileID: profile)
        guard let language = pef?.language ?? architecture?.languageID, try string(res["profile_id"]) == profile else { throw Invalid.document }
        let digits = architecture == .ppc64 || architecture == .x86_64 ? 16 : 8
        for d in [req, res] {
            guard try integer(d["schema_version"], minimum: 1, maximum: 1) == 1, try string(d["operation"]) == operation else { throw Invalid.document }
            for k in ["acquisition_packet_id", "evidence_request_id", "contract_set_id"] { _ = try string(d[k], nonempty: true) }
        }
        for k in ["acquisition_packet_id", "evidence_request_id", "contract_set_id"] { guard try exact(string(req[k]), string(res[k])) else { throw Invalid.binding } }
        _ = try string(req["specimen_label"])
        let actualHash = SHA256.hash(data: request).map { String(format: "%02x", $0) }.joined()
        guard try hash(res["request_sha256"]) == actualHash else { throw Invalid.binding }
        let source = try object(req["source"], ["evidence_id", "executable_sha256", "info_plist_sha256", "slice_index"])
        let input = try object(res["input"], ["evidence_id", "executable_sha256", "info_plist_sha256", "slice_index", "macho_file_type"])
        _ = try string(source["evidence_id"], nonempty: true)
        for k in ["executable_sha256", "info_plist_sha256"] { _ = try hash(source[k]) }
        for k in ["evidence_id", "executable_sha256", "info_plist_sha256"] { guard try exact(string(source[k]), string(input[k])) else { throw Invalid.binding } }
        guard try integer(source["slice_index"], minimum: 0, maximum: UInt64(UInt32.max)) == integer(input["slice_index"], minimum: 0, maximum: UInt64(UInt32.max)) else { throw Invalid.binding }
        let fileType = try integer(input["macho_file_type"], minimum: 0, maximum: UInt64(UInt32.max))
        guard (fileType == 0) == (pef != nil) else { throw Invalid.binding }
        if pef != nil {
            guard try integer(source["slice_index"], minimum: 0, maximum: 0) == 0,
                  try hash(source["info_plist_sha256"]) == PharosPEF.digest(PharosPEF.packetMetadata) else { throw Invalid.binding }
        }
        let engine = try object(res["engine"], ["pharos_version", "ghidra_version", "ghidra_revision", "runtime_id", "java_version", "java_arch", "language_id", "compiler_spec"])
        for (key, value) in engine { _ = try string(value, nonempty: key == "pharos_version") }
        let host = try object(res["analysis_host"], ["macos_version", "architecture"])
        _ = try string(host["macos_version"], nonempty: true); guard try string(host["architecture"]) == "arm64" else { throw Invalid.document }
        guard let requests = req["functions"] as? [Any], !requests.isEmpty, let results = res["results"] as? [Any], results.count == requests.count else { throw Invalid.binding }
        var ids = Set<Data>(), hasC = false, hasCompleted = false, importTainted = false, noEngineOutcomes = true
        for (r, a) in zip(requests, results) {
            let wanted = try object(r, ["function_request_id", "selector"])
            let row = try object(a, ["function_request_id", "selector", "resolved_location", "status", "reason_code", "diagnostic", "limitations", "c"])
            let id = try string(wanted["function_request_id"], nonempty: true)
            let selected = try selector(wanted["selector"], digits: digits)
            let returned = try selector(row["selector"], digits: digits)
            if pef != nil {
                guard selected["kind"] == "SECTION_OFFSET", selected["segment"] == "PEF",
                      let name = selected["section"], let n = Int(name), (1...32767).contains(n), String(n) == name else { throw Invalid.document }
            }
            guard ids.insert(Data(id.utf8)).inserted, try exact(string(row["function_request_id"]), id), selected.keys.allSatisfy({ exact(selected[$0]!, returned[$0]!) }) else { throw Invalid.binding }
            let status = try string(row["status"]), reason = try string(row["reason_code"]), diagnostic = try string(row["diagnostic"]), c = try string(row["c"])
            guard let limitations = row["limitations"] as? [String], limitations.allSatisfy({!$0.isEmpty}) else { throw Invalid.document }
            if status == "COMPLETED" { guard !c.isEmpty, reason.isEmpty else { throw Invalid.document } }
            else if status == "INCOMPLETE" { guard !reason.isEmpty, !diagnostic.isEmpty, !limitations.isEmpty else { throw Invalid.document } }
            else { guard ["FAILED", "UNSUPPORTED", "CANCELLED", "NOT_RUN"].contains(status), c.isEmpty, !reason.isEmpty, !diagnostic.isEmpty else { throw Invalid.document } }
            if !(row["resolved_location"] is NSNull) {
                let loc = try object(row["resolved_location"], ["section_index", "segment", "section", "section_offset", "file_offset", "linked_va", "analysis_address_space", "analysis_entry", "boundary_basis"])
                _ = try integer(loc["section_index"], minimum: 1, maximum: UInt64(UInt32.max)); _ = try string(loc["segment"]); _ = try string(loc["section"], nonempty: true); _ = try string(loc["analysis_address_space"], nonempty: true)
                guard hex(try string(loc["section_offset"]), digits: digits), hex(try string(loc["file_offset"]), digits: 16), hex(try string(loc["analysis_entry"]), digits: 16) else { throw Invalid.document }
                let va = try string(loc["linked_va"]), basis = try string(loc["boundary_basis"])
                guard (va.isEmpty || hex(va, digits: digits)), ["ghidra_analysis", "created_at_requested_entry", "unresolved"].contains(basis), c.isEmpty || basis != "unresolved" else { throw Invalid.document }
                guard let entry = UInt64(try string(loc["analysis_entry"]).dropFirst(2), radix: 16),
                      entry % (pef?.alignment ?? ((architecture == .i386 || architecture == .x86_64) ? 1 : 4)) == 0,
                      (pef == nil || entry <= UInt64(UInt32.max)) else { throw Invalid.document }
                if fileType <= 1 && !va.isEmpty { throw Invalid.binding }
                if fileType > 1 && va.isEmpty { throw Invalid.binding }
                if selected["kind"] == "SECTION_OFFSET" {
                    guard fileType <= 1, try exact(string(loc["segment"]), selected["segment"]!), try exact(string(loc["section"]), selected["section"]!), try exact(string(loc["section_offset"]), selected["section_offset"]!) else { throw Invalid.binding }
                }
                if selected["kind"] == "LINKED_VA" {
                    guard fileType > 1, va == selected["linked_va"], try string(loc["analysis_entry"]) == va else { throw Invalid.binding }
                }
            } else if !c.isEmpty || status == "COMPLETED" { throw Invalid.document }
            hasC = hasC || !c.isEmpty
            hasCompleted = hasCompleted || status == "COMPLETED"
            importTainted = importTainted || ["IMPORT_RELOCATION_UNRESOLVED", "IMPORT_COVERAGE_UNKNOWN"].contains(reason)
            noEngineOutcomes = noEngineOutcomes && c.isEmpty && ["FAILED", "UNSUPPORTED", "CANCELLED", "NOT_RUN"].contains(status) && ["ENGINE_UNAVAILABLE", "ENGINE_FAILED", "HOST_RESOURCE", "UNSUPPORTED_PROFILE", "UNSUPPORTED_FILE_TYPE", "USER_CANCELLED", "PRIOR_CANCELLATION", "CANCELLED_BEFORE_START", "INTERRUPTED"].contains(reason)
        }
        guard !importTainted || !hasCompleted else { throw Invalid.binding }
        let fixed = ["ghidra_version": "12.2", "ghidra_revision": "8ca9077040cc43cd790babcfccf19475622a3e9a", "runtime_id": "temurin-25.0.5.1+2-macos-aarch64", "java_arch": "aarch64", "language_id": language, "compiler_spec": (architecture?.compilerSpec ?? "default")]
        var qualified = !(try string(engine["java_version"])).isEmpty
        for (k, v) in fixed { let actual = try string(engine[k]); qualified = qualified && actual == v }
        guard qualified || (!hasC && noEngineOutcomes) else { throw Invalid.binding }
    }

    enum ImportCoverage { case verifiedComplete, unresolved, unknown }
    // This supplements document checks. The caller must still witness these
    // bytes and bind the packet owner and Ghidra's actual mapping/boundaries.
    static func validateLocations(request: Data, result: Data, executable: Data, infoPlist: Data, importCoverage: ImportCoverage) throws {
        try validate(request: request, result: result)
        let req = try document(request), res = try document(result)
        let source = try object(req["source"], ["evidence_id", "executable_sha256", "info_plist_sha256", "slice_index"])
        let executableHash = SHA256.hash(data: executable).map { String(format: "%02x", $0) }.joined()
        let plistHash = SHA256.hash(data: infoPlist).map { String(format: "%02x", $0) }.joined()
        guard try hash(source["executable_sha256"]) == executableHash, try hash(source["info_plist_sha256"]) == plistHash else { throw Invalid.binding }
        let profile = try string(req["profile_id"])
        let pef = PharosPEF.Architecture.from(profile: profile)
        let index = try integer(source["slice_index"], minimum: 0, maximum: UInt64(UInt32.max))
        let slice: GeneralMachOSlice?
        if let pef {
            guard index == 0, infoPlist == PharosPEF.packetMetadata, try PharosPEF.detect(executable) == pef else { throw Invalid.binding }
            slice = nil
        } else {
            guard let plist = try PropertyListSerialization.propertyList(from: infoPlist, options: [], format: nil) as? [String: Any],
                  let package = plist["CFBundlePackageType"] as? String, package == "KEXT",
                  let name = plist["CFBundleExecutable"] as? String, !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains(":") else { throw Invalid.document }
            let selected = try GeneralMachOSlice.select(executable, index: UInt32(index))
            guard selected.architecture.profileID == profile else { throw Invalid.binding }
            slice = selected
        }
        let fileType = slice?.fileType ?? 0
        do {
            let input = try object(res["input"], ["evidence_id", "executable_sha256", "info_plist_sha256", "slice_index", "macho_file_type"])
            guard try integer(input["macho_file_type"], minimum: 0, maximum: UInt64(UInt32.max)) == UInt64(fileType),
                  let requests = req["functions"] as? [[String: Any]], let results = res["results"] as? [[String: Any]] else { throw Invalid.binding }
            if results.contains(where: { !(($0["c"] as? String) ?? "").isEmpty }) {
                let engine = try object(res["engine"], ["pharos_version", "ghidra_version", "ghidra_revision", "runtime_id", "java_version", "java_arch", "language_id", "compiler_spec"])
                guard try string(engine["java_version"]) == "25.0.5.1" else { throw Invalid.binding }
            }
            let digits = (slice?.architecture == .ppc64 || slice?.architecture == .x86_64) ? 16 : 8
            for (wanted, row) in zip(requests, results) {
                let status = try string(row["status"])
                if importCoverage != .verifiedComplete && status == "COMPLETED" { throw Invalid.binding }
                if row["resolved_location"] is NSNull { continue }
                let sel = try selector(wanted["selector"], digits: digits)
                let loc = try object(row["resolved_location"], ["section_index", "segment", "section", "section_offset", "file_offset", "linked_va", "analysis_address_space", "analysis_entry", "boundary_basis"])
                let original: GeneralMachOSlice.Location
                if let pef {
                    original = try PharosPEF.packetLocation(executable, architecture: pef, selector: sel)
                } else if let slice {
                    switch sel["kind"]! {
                    case "SYMBOL": original = try slice.resolveSymbol(sel["symbol"]!)
                    case "SECTION_OFFSET":
                        guard let offset = UInt64(sel["section_offset"]!.dropFirst(2), radix:16) else { throw Invalid.document }
                        original = try slice.resolveSection(segment:sel["segment"]!, section:sel["section"]!, offset:offset)
                    case "LINKED_VA":
                        guard slice.fileType != 1, let va = UInt64(sel["linked_va"]!.dropFirst(2), radix:16) else { throw Invalid.binding }
                        original = try slice.resolveVA(va)
                    default: throw Invalid.document
                    }
                } else { throw Invalid.binding }
                let va = fileType <= 1 ? "" : "0x" + String(original.linkedVA, radix:16)
                guard try integer(loc["section_index"], minimum:1, maximum:UInt64(UInt32.max)) == UInt64(original.sectionIndex),
                      try exact(string(loc["segment"]), original.segment), try exact(string(loc["section"]), original.section),
                      try string(loc["section_offset"]) == "0x" + String(original.sectionOffset, radix:16),
                      try string(loc["file_offset"]) == "0x" + String(original.fileOffset, radix:16),
                      try string(loc["linked_va"]) == va,
                      try string(loc["analysis_address_space"]) == "ram" else { throw Invalid.binding }
                if pef == nil {
                    guard try string(loc["analysis_entry"]) == "0x" + String(original.linkedVA, radix:16) else { throw Invalid.binding }
                }
            }
            return
        }
    }
}
