import Foundation
import CryptoKit
import CoreFoundation

/// Builds a terminal report from the current-job checkpoint. The caller must
/// first establish that the old worker and its descendants have stopped, then
/// validate the returned report against the witnessed packet before publication.
enum PharosCompletion {
    enum Termination { case stopped, workerFailed, interrupted, engineUnavailable }
    enum Invalid: LocalizedError {
        case checkpoint, oversized
        var errorDescription: String? { self == .checkpoint ? "The saved checkpoint does not match this request." : "The completed return report is too large to publish." }
    }
    private static func same(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }
    private static func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    // Match Gson's JSON escaping so the worker can reserve the exact bytes the
    // native publisher will write. Key order does not affect encoded length.
    static func encode(_ value: Any) throws -> Data {
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed])
        guard let text = String(data: data, encoding: .utf8),
              let encoded = text.replacingOccurrences(of: "\u{2028}", with: "\\u2028").replacingOccurrences(of: "\u{2029}", with: "\\u2029").data(using: .utf8) else { throw Invalid.checkpoint }
        return encoded
    }

    static func build(request: Data, checkpoint: Data, thinSHA256: String, fileType: UInt32,
                      engine: [String: Any], host: [String: Any], termination: Termination) throws -> Data {
        let req = try PharosContract.parseStrictObject(request)
        let saved = try PharosContract.parseStrictObject(checkpoint, maximumBytes: 32 * 1024 * 1024 + 8192)
        guard Set(saved.keys) == ["request_sha256", "executable_sha256", "thin_sha256", "report_base_sha256", "current_function_id", "worker_pid", "engine_observed", "import_coverage", "completed"],
              let requestHash = saved["request_sha256"] as? String, same(requestHash, hash(request)),
              let source = req["source"] as? [String: Any], let executableHash = source["executable_sha256"] as? String,
              let savedExecutable = saved["executable_sha256"] as? String, same(savedExecutable, executableHash),
              let savedThin = saved["thin_sha256"] as? String, same(savedThin, thinSHA256),
              let savedBaseHash = saved["report_base_sha256"] as? String,
              let current = saved["current_function_id"] as? String,
              let pid = saved["worker_pid"] as? NSNumber, CFGetTypeID(pid) != CFBooleanGetTypeID(),
              !["f", "d"].contains(String(cString: pid.objCType)), pid.int64Value >= 0,
              let observed = saved["engine_observed"] as? NSNumber, CFGetTypeID(observed) == CFBooleanGetTypeID(),
              let coverage = saved["import_coverage"] as? String, ["unknown", "unresolved"].contains(coverage),
              let functions = req["functions"] as? [[String: Any]], !functions.isEmpty,
              let done = saved["completed"] as? [[String: Any]], done.count <= functions.count,
              (fileType > 0 || (req["profile_id"] as? String).flatMap(PharosPEF.Architecture.from(profile:)) != nil) else { throw Invalid.checkpoint }
        for (index, row) in done.enumerated() {
            guard let actual = row["function_request_id"] as? String,
                  let wanted = functions[index]["function_request_id"] as? String, same(actual, wanted),
                  let status = row["status"] as? String, status != "COMPLETED" else { throw Invalid.checkpoint }
        }
        if !current.isEmpty {
            guard done.count < functions.count, let expected = functions[done.count]["function_request_id"] as? String,
                  same(current, expected) else { throw Invalid.checkpoint }
        }
        if termination == .engineUnavailable && (!done.isEmpty || !current.isEmpty || observed.boolValue) { throw Invalid.checkpoint }
        var rows = done
        for i in done.count..<functions.count {
            guard let id = functions[i]["function_request_id"] as? String,
                  let selector = functions[i]["selector"] as? [String: Any] else { throw Invalid.checkpoint }
            let active = i == done.count && !current.isEmpty
            let status: String, reason: String, diagnostic: String
            if termination == .engineUnavailable {
                status = "FAILED"; reason = "ENGINE_UNAVAILABLE"; diagnostic = "Unavailable."
            } else if active && termination == .stopped {
                status = "CANCELLED"; reason = "USER_CANCELLED"; diagnostic = "Stopped."
            } else if active {
                status = "FAILED"; reason = termination == .interrupted ? "INTERRUPTED" : "ENGINE_FAILED"
                diagnostic = termination == .interrupted ? "Interrupted." : "Engine failed."
            } else {
                status = "NOT_RUN"; reason = termination == .stopped ? "PRIOR_CANCELLATION" : "ENGINE_FAILED"
                diagnostic = "Not started."
            }
            rows.append(["function_request_id":id, "selector":selector, "resolved_location":NSNull(), "status":status,
                         "reason_code":reason, "diagnostic":diagnostic, "limitations":[String](), "c":""])
        }
        var input = source; input["macho_file_type"] = fileType
        var output = [String: Any]()
        for key in ["schema_version", "operation", "acquisition_packet_id", "evidence_request_id", "contract_set_id", "profile_id"] {
            guard let value = req[key] else { throw Invalid.checkpoint }; output[key] = value
        }
        output["request_sha256"] = requestHash; output["input"] = input; output["engine"] = engine
        output["analysis_host"] = host; output["results"] = [Any]()
        guard try same(savedBaseHash, hash(encode(output))) else { throw Invalid.checkpoint }
        let actualEngine: [String: Any] = observed.boolValue ? engine :
            ["pharos_version":"1", "ghidra_version":"", "ghidra_revision":"", "runtime_id":"", "java_version":"", "java_arch":"", "language_id":"", "compiler_spec":""]
        output["engine"] = actualEngine; output["results"] = rows
        let bytes = try encode(output)
        guard bytes.count <= 16 * 1024 * 1024 else { throw Invalid.oversized }
        try PharosContract.validate(request: request, result: bytes)
        return bytes
    }
}
