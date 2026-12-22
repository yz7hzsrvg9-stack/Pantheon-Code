import Foundation
import CryptoKit
import CoreFoundation

/// Builds the fixed worker's private manifest from already witnessed bytes.
/// The caller owns stable contained reads and packet/owner identity checks.
enum PharosManifest {
    enum Invalid: LocalizedError {
        case request, input, reportTooLarge
        var errorDescription: String? {
            switch self {
            case .request: return "The selected-function request is malformed."
            case .input: return "The executable input does not match the request."
            case .reportTooLarge: return "The requested batch cannot fit in a complete return report."
            }
        }
    }
    struct Prepared { let descriptor: Data; let thin: Data; let fileType: UInt32; let engine: [String: Any]; let host: [String: Any] }
    private static func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }


    static func prepare(request: Data, executable: Data, infoPlist: Data) throws -> Prepared {
        let req = try PharosContract.parseStrictObject(request)
        guard let source = req["source"] as? [String: Any],
              let digest = source["executable_sha256"] as? String, digest == sha(executable),
              let infoDigest = source["info_plist_sha256"] as? String, infoDigest == sha(infoPlist),
              let number = source["slice_index"] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              !["f", "d"].contains(String(cString: number.objCType)), number.int64Value >= 0, number.uint64Value <= UInt64(UInt32.max),
              let functions = req["functions"] as? [[String: Any]], !functions.isEmpty else { throw Invalid.input }
        guard let profile = req["profile_id"] as? String else { throw Invalid.input }
        let pef = PharosPEF.Architecture.from(profile: profile)
        let architecture = MachOArchitectures.Architecture.from(profileID: profile)
        guard let language = pef?.language ?? architecture?.languageID else { throw Invalid.input }
        let generalSlice: GeneralMachOSlice?
        if let pef {
            guard number.uint32Value == 0, try PharosPEF.detect(executable) == pef else { throw Invalid.input }
            generalSlice = nil
        } else {
            let slice = try GeneralMachOSlice.select(executable, index: number.uint32Value)
            guard slice.architecture == architecture, slice.fileType != 0 else { throw Invalid.input }
            generalSlice = slice
        }
        let fileType = generalSlice?.fileType ?? 0
        let thin = generalSlice?.bytes ?? executable

        // Validate the complete request and prove a minimal terminal report fits.
        // All rows below are no-C placeholders and never leave this preflight.
        var placeholders = [[String: Any]]()
        for f in functions {
            guard let id = f["function_request_id"] as? String, let selector = f["selector"] as? [String: Any] else { throw Invalid.request }
            placeholders.append(["function_request_id":id, "selector":selector, "resolved_location":NSNull(), "status":"NOT_RUN",
                                 "reason_code":"PRIOR_CANCELLATION", "diagnostic":"Not started.", "limitations":[String](), "c":""])
        }
        var input = source; input["macho_file_type"] = fileType
        var report = [String: Any]()
        for key in ["schema_version", "operation", "acquisition_packet_id", "evidence_request_id", "contract_set_id", "profile_id"] {
            guard let v = req[key] else { throw Invalid.request }; report[key] = v
        }
        report["request_sha256"] = sha(request); report["input"] = input; report["results"] = placeholders
        let engine: [String: Any] = ["pharos_version":"1", "ghidra_version":"12.2", "ghidra_revision":"8ca9077040cc43cd790babcfccf19475622a3e9a", "runtime_id":"temurin-25.0.5.1+2-macos-aarch64", "java_version":"25.0.5.1", "java_arch":"aarch64", "language_id":language, "compiler_spec":(architecture?.compilerSpec ?? "default")]
        let process = ProcessInfo.processInfo
        let description = process.operatingSystemVersionString
        let encodedDescription = try PharosCompletion.encode([description])
        let version = process.operatingSystemVersion
        // Pantheon reserves 256 encoded bytes for this description. If a
        // future host supplies a longer one, retain its exact numeric version.
        let osVersion = encodedDescription.count <= 260 ? description : "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
        let host: [String: Any] = ["macos_version":osVersion, "architecture":"arm64"]
        report["engine"] = engine
        report["analysis_host"] = host
        let minimal = try PharosCompletion.encode(report)
        guard minimal.count <= 16 * 1024 * 1024 else { throw Invalid.reportTooLarge }
        try PharosContract.validateLocations(request: request, result: minimal, executable: executable, infoPlist: infoPlist, importCoverage: .unknown)

        var entries = [[String: Any]]()
        for f in functions {
            guard let id = f["function_request_id"] as? String, let selector = f["selector"] as? [String: String],
                  let kind = selector["kind"] else { throw Invalid.request }
            var row: [String: Any] = ["function_request_id":id, "selector":selector, "original_location":NSNull()]
            do {
                let location: GeneralMachOSlice.Location
                if let pef {
                    location = try PharosPEF.packetLocation(executable, architecture: pef, selector: selector)
                } else if let slice = generalSlice {
                    switch kind {
                    case "SYMBOL": location = try slice.resolveSymbol(selector["symbol"]!)
                    case "SECTION_OFFSET":
                        guard slice.fileType == 1, let offset = UInt64(selector["section_offset"]!.dropFirst(2), radix:16) else { throw MachOSlice.AdmissionError.unsupported }
                        location = try slice.resolveSection(segment:selector["segment"]!, section:selector["section"]!, offset:offset)
                    case "LINKED_VA":
                        guard slice.fileType != 1, let va = UInt64(selector["linked_va"]!.dropFirst(2), radix:16) else { throw MachOSlice.AdmissionError.unsupported }
                        location = try slice.resolveVA(va)
                    default: throw MachOSlice.AdmissionError.unsupported
                    }
                } else { throw Invalid.input }
                row["original_location"] = ["section_index":location.sectionIndex, "segment":location.segment, "section":location.section,
                    "section_offset":"0x" + String(location.sectionOffset, radix:16), "file_offset":"0x" + String(location.fileOffset, radix:16),
                    "linked_va": fileType <= 1 ? "" : "0x" + String(location.linkedVA, radix:16)]
                if pef == nil { row["expected_analysis_entry"] = "0x" + String(location.linkedVA, radix:16) }
            } catch let error as MachOSlice.AdmissionError {
                let status: String, reason: String, diagnostic: String
                switch error {
                case .notFound: status = "FAILED"; reason = "FUNCTION_NOT_FOUND"; diagnostic = "The exact requested symbol or section was not found."
                case .ambiguous: status = "FAILED"; reason = "FUNCTION_AMBIGUOUS"; diagnostic = "The exact requested symbol or section is ambiguous."
                case .invalidEntry, .wrongSlice: status = "FAILED"; reason = "INVALID_ENTRY"; diagnostic = "The requested entry is not a valid executable instruction location."
                case .unsupported: status = "UNSUPPORTED"; reason = "UNSUPPORTED_FILE_TYPE"; diagnostic = "This selected file type or selector is not qualified for the fixed profile."
                case .malformed: throw Invalid.input
                }
                row["preflight_status"] = status; row["preflight_reason"] = reason; row["preflight_diagnostic"] = diagnostic
            }
            entries.append(row)
        }
        func terminal(_ entry: [String: Any], _ status: String, _ reason: String, _ diagnostic: String) -> [String: Any] {
            ["function_request_id":entry["function_request_id"]!, "selector":entry["selector"]!, "resolved_location":NSNull(),
             "status":status, "reason_code":reason, "diagnostic":diagnostic, "limitations":[String](), "c":""]
        }
        var reservations = [[String: Any]]()
        for entry in entries {
            var choices = [terminal(entry, "NOT_RUN", "PRIOR_CANCELLATION", "Not started."),
                           terminal(entry, "NOT_RUN", "ENGINE_FAILED", "Not started."),
                           terminal(entry, "CANCELLED", "USER_CANCELLED", "Stopped."),
                           terminal(entry, "FAILED", "ENGINE_FAILED", "Engine failed."),
                           terminal(entry, "FAILED", "ENGINE_UNAVAILABLE", "Unavailable."),
                           terminal(entry, "FAILED", "INTERRUPTED", "Interrupted."),
                           terminal(entry, "UNSUPPORTED", "UNSUPPORTED_PROFILE", "Unsupported address space."),
                           terminal(entry, "FAILED", "INVALID_ENTRY", "Invalid entry."),
                           terminal(entry, "FAILED", "OUTPUT_TOO_LARGE", "Too large.")]
            if let status = entry["preflight_status"] as? String, let reason = entry["preflight_reason"] as? String,
               let diagnostic = entry["preflight_diagnostic"] as? String { choices.append(terminal(entry, status, reason, diagnostic)) }
            var largest = choices[0], largestCount = try PharosCompletion.encode(largest).count
            for candidate in choices.dropFirst() {
                let count = try PharosCompletion.encode(candidate).count
                if count > largestCount { largest = candidate; largestCount = count }
            }
            reservations.append(largest)
        }
        var reportBase = report; reportBase["results"] = [Any]()
        var estimate = reportBase; estimate["results"] = reservations
        guard try PharosCompletion.encode(estimate).count <= 16 * 1024 * 1024 else { throw Invalid.reportTooLarge }
        let reportBaseHash = try sha(PharosCompletion.encode(reportBase))
        let manifest: [String: Any] = ["request_sha256":sha(request), "executable_sha256":digest, "thin_sha256":sha(thin), "functions":entries,
                                        "report_base":reportBase, "report_base_sha256":reportBaseHash, "reservation_rows":reservations]
        return Prepared(descriptor: try PharosCompletion.encode(manifest), thin: thin, fileType: fileType, engine: engine, host: host)
    }
}
