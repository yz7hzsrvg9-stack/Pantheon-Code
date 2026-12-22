// Copyright (C) 2026 David Robinson.
// SPDX-License-Identifier: GPL-2.0-or-later
// Uses the GPLv3 option when combined with Apache-2.0 Ghidra APIs; see COPYRIGHT.
// Fixed headless worker for Pharos. Its manifest is produced from the admitted
// request and an immutable thin snapshot by the native packet owner.
import com.google.gson.*;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.util.exception.CancelledException;
import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class PharosExport extends GhidraScript {
    private static final int DOCUMENT_CAP = 16 * 1024 * 1024;
    private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
    private Path checkpointPath;
    private JsonObject checkpoint;
    private JsonArray planned;
    private JsonArray completed;
    private JsonObject reportBase;
    private JsonArray reservationRows;
    private String importReason;
    private String importDiagnostic;
    private boolean ppc32;
    private boolean powerPC;
    private boolean pef;

    static boolean runtimeMatches(Path bundled, Path actual, String version, String architecture) throws IOException {
        return version.equals("25.0.5.1") && architecture.equals("aarch64") && Files.isSameFile(bundled, actual);
    }

    private String value(JsonObject o, String key) {
        JsonElement e = o.get(key);
        if (e == null || !e.isJsonPrimitive() || !e.getAsJsonPrimitive().isString()) throw new IllegalArgumentException("Missing string " + key);
        return e.getAsString();
    }
    private String sha256(FileBytes file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        for (long offset = 0; offset < file.getSize();) {
            monitor.checkCancelled();
            int count = (int)Math.min(buffer.length, file.getSize() - offset);
            int read = file.getOriginalBytes(offset, buffer, 0, count);
            if (read != count) throw new IOException("Short read from imported original bytes");
            digest.update(buffer, 0, read); offset += read;
        }
        StringBuilder result = new StringBuilder();
        for (byte b : digest.digest()) result.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return result.toString();
    }
    private void saveCheckpoint() throws IOException {
        byte[] data = gson.toJson(checkpoint).getBytes(StandardCharsets.UTF_8);
        // The private checkpoint may repeat a request-sized active ID in
        // addition to a report-sized completed prefix.
        if (data.length > DOCUMENT_CAP * 2L + 8192L) throw new IOException("Checkpoint exceeds its derived bound");
        Path parent = checkpointPath.toAbsolutePath().getParent();
        Path temp = Files.createTempFile(parent, ".pharos-checkpoint-", ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer bytes = ByteBuffer.wrap(data);
                while (bytes.hasRemaining()) channel.write(bytes);
                channel.force(true);
            }
            Files.move(temp, checkpointPath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try (FileChannel directory = FileChannel.open(parent, StandardOpenOption.READ)) { directory.force(true); }
            catch (UnsupportedOperationException ignored) { /* platform has no directory force API */ }
        } finally { Files.deleteIfExists(temp); }
    }
    private JsonObject outcome(JsonObject function, String status, String reason, String diagnostic) {
        JsonObject row = new JsonObject();
        row.addProperty("function_request_id", value(function, "function_request_id"));
        row.add("selector", function.get("selector").deepCopy());
        row.add("resolved_location", JsonNull.INSTANCE);
        row.addProperty("status", status); row.addProperty("reason_code", reason);
        row.addProperty("diagnostic", diagnostic); row.add("limitations", new JsonArray()); row.addProperty("c", "");
        return row;
    }
    static boolean fitsReport(JsonObject base, JsonArray done, JsonObject candidate, JsonArray reserved, int nextIndex) {
        JsonObject report = base.deepCopy();
        JsonArray rows = new JsonArray();
        for (JsonElement row : done) rows.add(row.deepCopy());
        if (candidate != null) rows.add(candidate.deepCopy());
        for (int i = nextIndex; i < reserved.size(); i++) rows.add(reserved.get(i).deepCopy());
        report.add("results", rows);
        Gson encoder = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
        return encoder.toJson(report).getBytes(StandardCharsets.UTF_8).length <= DOCUMENT_CAP;
    }
    private boolean fitsWithRemaining(JsonObject candidate, int nextIndex) {
        return fitsReport(reportBase, completed, candidate, reservationRows, nextIndex);
    }
    private void inspectRelocations() throws CancelledException {
        int unsupported = 0, failed = 0;
        Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
        while (it.hasNext()) {
            monitor.checkCancelled();
            Relocation relocation = it.next();
            Relocation.Status status = relocation.getStatus();
            if (status == Relocation.Status.UNSUPPORTED || status == Relocation.Status.FAILURE || status == Relocation.Status.PARTIAL) unsupported++;
            else if (status == Relocation.Status.UNKNOWN) failed++;
            if (status == Relocation.Status.UNSUPPORTED || status == Relocation.Status.FAILURE || status == Relocation.Status.PARTIAL || status == Relocation.Status.UNKNOWN)
                println("PHAROS_GHIDRA_RELOCATION address=" + relocation.getAddress() + " type=" + relocation.getType() + " status=" + status + " symbol=" + String.valueOf(relocation.getSymbolName()));
        }
        if (unsupported > 0) {
            importReason = "IMPORT_RELOCATION_UNRESOLVED";
            importDiagnostic = "The import records unsupported or failed relocations; their effect on this function is unknown.";
        } else {
            // A missing or skipped relocation record does not establish complete import coverage.
            importReason = "IMPORT_COVERAGE_UNKNOWN";
            importDiagnostic = "The completeness of import and relocation coverage has not been established.";
        }
        println("PHAROS_IMPORT_STATUS unsupported_or_failed=" + unsupported + " unknown=" + failed);
    }
    private String originalInstruction(Address address, FileBytes original) throws Exception {
        Instruction instruction = currentProgram.getListing().getInstructionContaining(address);
        Address start = instruction != null ? instruction.getAddress() : address;
        AddressSourceInfo source = currentProgram.getMemory().getAddressSourceInfo(start);
        long offset = source != null ? source.getFileOffset() : -1;
        int length = instruction != null ? instruction.getLength() : (powerPC ? 4 : 1);
        if (offset < 0 || offset > original.getSize() || length > original.getSize() - offset)
            return "Original instruction bytes unavailable at analysis address " + start + ".";
        StringBuilder bytes = new StringBuilder();
        for (int i = 0; i < length; i++) bytes.append(String.format("%02x", original.getOriginalByte(offset + i) & 0xff));
        return "Original instruction at thin-file offset 0x" + Long.toHexString(offset) + ": " + bytes +
            (instruction != null ? " (Ghidra disassembly: " + instruction + ")." : ".");
    }
    private long originalU32(FileBytes file, long offset) throws Exception {
        if (offset < 0 || offset > file.getSize() || file.getSize() - offset < 4) throw new IOException("Truncated original Mach-O");
        long value = 0;
        for (int i = 0; i < 4; i++) value = (value << 8) | (file.getOriginalByte(offset + i) & 0xffL);
        return value;
    }
    private String originalSymbol(FileBytes file, long offset, long end) throws Exception {
        if (offset < 0 || offset >= end || end > file.getSize()) throw new IOException("Invalid original symbol name");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        while (offset < end) {
            int b = file.getOriginalByte(offset++) & 0xff;
            if (b == 0) return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
            bytes.write(b);
        }
        throw new IOException("Unterminated original symbol name");
    }
    /* The import's relocation records may themselves have incorrect addresses.
     * Read the original Mach-O records and symbol table for evidence instead. */
    private List<String> originalRelocations(JsonObject location, Function function, FileBytes file) throws Exception {
        long sectionIndex = location.get("section_index").getAsLong(), commands = originalU32(file, 16), commandBytes = originalU32(file, 20);
        long pos = 28, end = pos + commandBytes, ordinal = 0, sectionAddress = -1, sectionSize = 0, fileOffset = 0, relocOffset = 0, relocCount = 0;
        long symbolOffset = -1, symbolCount = 0, strings = 0, stringSize = 0;
        if (originalU32(file, 0) != 0xfeedfaceL || originalU32(file, 12) != 1 || end > file.getSize()) throw new IOException("Invalid original object");
        for (long i = 0; i < commands; i++) {
            monitor.checkCancelled(); long command = originalU32(file, pos), length = originalU32(file, pos + 4);
            if (length < 8 || length > end - pos) throw new IOException("Invalid original load command");
            if (command == 1) {
                long count = originalU32(file, pos + 48);
                if (length < 56 || count > (length - 56) / 68) throw new IOException("Invalid original sections");
                for (long j = 0; j < count; j++) {
                    long section = pos + 56 + j * 68; ordinal++;
                    if (ordinal == sectionIndex) {
                        sectionAddress = originalU32(file, section + 32); sectionSize = originalU32(file, section + 36);
                        fileOffset = originalU32(file, section + 40); relocOffset = originalU32(file, section + 48); relocCount = originalU32(file, section + 52);
                    }
                }
            } else if (command == 2) {
                if (length < 24 || symbolOffset >= 0) throw new IOException("Invalid original symbol table");
                symbolOffset = originalU32(file, pos + 8); symbolCount = originalU32(file, pos + 12);
                strings = originalU32(file, pos + 16); stringSize = originalU32(file, pos + 20);
            }
            pos += length;
        }
        if (pos != end || sectionAddress < 0 || relocOffset > file.getSize() || relocCount > (file.getSize() - relocOffset) / 8 ||
            (symbolOffset >= 0 && (symbolOffset > file.getSize() || symbolCount > (file.getSize() - symbolOffset) / 12 ||
            strings > file.getSize() || stringSize > file.getSize() - strings))) throw new IOException("Invalid original relocation bounds");
        List<String> evidence = new ArrayList<>();
        for (long i = 0; i < relocCount; i++) {
            monitor.checkCancelled(); long address = originalU32(file, relocOffset + i * 8), bits = originalU32(file, relocOffset + i * 8 + 4);
            if ((address & 0x80000000L) != 0 || (bits & 0x10L) == 0 || address >= sectionSize || sectionSize - address < 4 || sectionAddress + address > 0xffffffffL) continue;
            Address mapped = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(sectionAddress + address);
            if (!function.getBody().contains(mapped)) continue;
            long symbolIndex = bits >>> 8;
            if (fileOffset > file.getSize() || address > file.getSize() - fileOffset || file.getSize() - fileOffset - address < 4) throw new IOException("Invalid original relocation target");
            String symbol = "unavailable (no original symbol table)";
            if (symbolOffset >= 0) {
                if (symbolIndex >= symbolCount) throw new IOException("Invalid original relocation symbol");
                long nameOffset = originalU32(file, symbolOffset + symbolIndex * 12);
                if (nameOffset >= stringSize) throw new IOException("Invalid original symbol name");
                symbol = originalSymbol(file, strings + nameOffset, strings + stringSize);
            }
            StringBuilder bytes = new StringBuilder(); for (int j = 0; j < 4; j++) bytes.append(String.format("%02x", file.getOriginalByte(fileOffset + address + j) & 0xff));
            String detail = "Original relocation at section offset 0x" + Long.toHexString(address) + ", type " + (bits & 15) + ", external symbol " + symbol +
                "; original instruction bytes " + bytes + " at thin-file offset 0x" + Long.toHexString(fileOffset + address) + ".";
            println("PHAROS_ORIGINAL_RELOCATION " + detail); evidence.add(detail);
        }
        return evidence;
    }
    private JsonObject analyse(JsonObject requested, DecompInterface decompiler, FileBytes original) throws Exception {
        JsonObject row = outcome(requested, "FAILED", "INVALID_ENTRY", "Invalid entry.");
        JsonElement rawLocation = requested.get("original_location");
        if (rawLocation == null || rawLocation.isJsonNull()) {
            if (requested.has("preflight_status")) {
                String status = value(requested, "preflight_status"), reason = value(requested, "preflight_reason");
                if ((status.equals("FAILED") && Arrays.asList("FUNCTION_NOT_FOUND", "FUNCTION_AMBIGUOUS", "INVALID_ENTRY").contains(reason)) ||
                    (status.equals("UNSUPPORTED") && reason.equals("UNSUPPORTED_FILE_TYPE")))
                    return outcome(requested, status, reason, value(requested, "preflight_diagnostic"));
                throw new IllegalArgumentException("Invalid preflight outcome");
            }
            return row;
        }
        if (!rawLocation.isJsonObject()) throw new IllegalArgumentException("Invalid original location");
        JsonObject originalLocation = rawLocation.getAsJsonObject();
        String offsetString = value(originalLocation, "file_offset");
        if (!offsetString.matches("0x(?:0|[1-9a-f][0-9a-f]{0,15})")) return row;
        final long offset;
        try { offset = Long.parseUnsignedLong(offsetString.substring(2), 16); }
        catch (NumberFormatException ex) { return row; }
        int minimum = powerPC ? 4 : (pef ? 2 : 1);
        if (offset < 0 || offset > original.getSize() || original.getSize() - offset < minimum) return row;
        Memory memory = currentProgram.getMemory();
        List<Address> candidates = memory.locateAddressesForFileOffset(offset);
        if (candidates.size() != 1) return row;
        Address entry = candidates.get(0);
        if (!entry.getAddressSpace().getName().equals("ram"))
            return outcome(requested, "UNSUPPORTED", "UNSUPPORTED_PROFILE", "Unsupported address space.");
        if (!pef) {
            String expectedEntry = value(requested, "expected_analysis_entry");
            if (!expectedEntry.matches("0x(?:0|[1-9a-f][0-9a-f]{0,15})") ||
                !expectedEntry.equals("0x" + Long.toUnsignedString(entry.getOffset(), 16))) return row;
        }
        MemoryBlock block = memory.getBlock(entry);
        if (block == null || !block.isInitialized() || !block.isExecute() || (entry.getOffset() % minimum != 0)) return row;
        for (int i = 0; i < minimum; i++) if (original.getOriginalByte(offset + i) != memory.getByte(entry.add(i))) return row;
        Function function = getFunctionAt(entry);
        String basis = "ghidra_analysis";
        if (function == null) {
            if (getFunctionContaining(entry) != null || (currentProgram.getListing().getInstructionContaining(entry) != null &&
                currentProgram.getListing().getInstructionAt(entry) == null) ||
                currentProgram.getListing().getDefinedDataContaining(entry) != null) return row;
            if (currentProgram.getListing().getInstructionAt(entry) == null && !disassemble(entry)) return row;
            function = createFunction(entry, null);
            basis = "created_at_requested_entry";
        }
        if (function == null || !entry.equals(function.getEntryPoint()) || function.getBody().isEmpty() ||
            currentProgram.getListing().getInstructionAt(entry) == null) return row;
        Instruction firstInstruction = currentProgram.getListing().getInstructionAt(entry);
        int instructionLength = firstInstruction.getLength();
        if (instructionLength < minimum || instructionLength > original.getSize() - offset) return row;
        for (int i = 0; i < instructionLength; i++) {
            AddressSourceInfo source = memory.getAddressSourceInfo(entry.add(i));
            if (source == null || source.getFileOffset() != offset + i || original.getOriginalByte(offset + i) != memory.getByte(entry.add(i))) return row;
        }
        JsonObject location = originalLocation.deepCopy();
        location.addProperty("analysis_address_space", entry.getAddressSpace().getName());
        location.addProperty("analysis_entry", "0x" + Long.toUnsignedString(entry.getOffset(), 16));
        location.addProperty("boundary_basis", basis);
        row.add("resolved_location", location);
        println("PHAROS_FUNCTION " + value(requested, "function_request_id"));
        DecompileResults result = decompiler.decompileFunction(function, 0, monitor);
        monitor.checkCancelled();
        String c = !result.decompileCompleted() || result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
        String message = result.getErrorMessage();
        row.addProperty("status", "INCOMPLETE");
        row.addProperty("reason_code", result.decompileCompleted() && c != null && !c.isEmpty() ? importReason : "DECOMPILER_INCOMPLETE");
        row.addProperty("diagnostic", result.decompileCompleted() ? importDiagnostic : "The decompiler did not complete; see the local engine log.");
        JsonArray limitations = new JsonArray(); limitations.add(importDiagnostic);
        limitations.add(originalInstruction(entry, original));
        List<String> originalRelocations = ppc32 && value(originalLocation, "linked_va").isEmpty()
            ? originalRelocations(originalLocation, function, original) : Collections.emptyList();
        if (!ppc32) limitations.add("Original relocation evidence for this architecture has not been independently decoded.");
        if (!originalRelocations.isEmpty()) {
            limitations.add(originalRelocations.get(0));
            if (originalRelocations.size() > 1) limitations.add(originalRelocations.get(originalRelocations.size() - 1));
            if (originalRelocations.size() > 2) limitations.add(originalRelocations.size() + " original external relocations occur in the inferred function; all are listed in the local engine log.");
        }
        if (!result.decompileCompleted()) limitations.add("The decompiler did not complete for this function.");
        if (message != null && !message.isEmpty()) println("PHAROS_DECOMPILER_DIAGNOSTIC " + message);
        row.add("limitations", limitations); row.addProperty("c", c == null ? "" : c);
        return row;
    }
    @Override public void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 3) throw new IllegalArgumentException("Expected worker manifest, checkpoint and bundled runtime paths");
        if (!runtimeMatches(Paths.get(arguments[2]), Paths.get(System.getProperty("java.home")),
                            System.getProperty("java.version"), System.getProperty("os.arch")))
            throw new IllegalStateException("The worker is not using the pinned bundled Apple Silicon runtime");
        Path manifestPath = Paths.get(arguments[0]); checkpointPath = Paths.get(arguments[1]);
        JsonObject manifest = JsonParser.parseString(Files.readString(manifestPath, StandardCharsets.UTF_8)).getAsJsonObject();
        String requestHash = value(manifest, "request_sha256"), executableHash = value(manifest, "executable_sha256"), thinHash = value(manifest, "thin_sha256"), reportBaseHash = value(manifest, "report_base_sha256");
        if (!requestHash.matches("[0-9a-f]{64}") || !executableHash.matches("[0-9a-f]{64}") || !thinHash.matches("[0-9a-f]{64}") || !reportBaseHash.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid worker binding");
        planned = manifest.getAsJsonArray("functions");
        if (planned == null || planned.isEmpty()) throw new IllegalArgumentException("No requested functions");
        reportBase = manifest.getAsJsonObject("report_base");
        reservationRows = manifest.getAsJsonArray("reservation_rows");
        if (reportBase == null || reservationRows == null || reservationRows.size() != planned.size() ||
            !value(reportBase, "request_sha256").equals(requestHash) ||
            !value(reportBase.getAsJsonObject("input"), "executable_sha256").equals(executableHash))
            throw new IllegalArgumentException("Invalid report reservation binding");
        String profile = value(reportBase, "profile_id"), language, compiler;
        switch (profile) {
            case "pharos.ppc32be.macosx.v1": language = "PowerPC:BE:32:default"; compiler = "macosx"; break;
            case "pharos.ppc64be.macosx.v1": language = "PowerPC:BE:64:default"; compiler = "macosx"; break;
            case "pharos.i386.macosx.v1": language = "x86:LE:32:default"; compiler = "gcc"; break;
            case "pharos.x86_64.macosx.v1": language = "x86:LE:64:default"; compiler = "gcc"; break;
            case "pharos.ppc32be.pef.v1": language = "PowerPC:BE:32:default"; compiler = "default"; pef = true; break;
            case "pharos.m68k.pef.v1": language = "68000:BE:32:default"; compiler = "default"; pef = true; break;
            default: throw new IllegalStateException("Unexpected profile");
        }
        JsonObject engine = reportBase.getAsJsonObject("engine");
        if (!value(engine, "language_id").equals(language) || !value(engine, "compiler_spec").equals(compiler) ||
            !currentProgram.getLanguageID().toString().equals(language) ||
            !currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals(compiler)) throw new IllegalStateException("Unexpected language or compiler specification");
        if (pef && !currentProgram.getExecutableFormat().equals("Preferred Executable Format (PEF)"))
            throw new IllegalStateException("Unexpected PEF loader");
        ppc32 = profile.equals("pharos.ppc32be.macosx.v1");
        powerPC = language.startsWith("PowerPC:");
        List<FileBytes> sources = currentProgram.getMemory().getAllFileBytes();
        if (sources.size() != 1 || !sha256(sources.get(0)).equals(thinHash)) throw new IllegalStateException("Imported bytes do not match immutable thin snapshot");
        if (!Files.isRegularFile(checkpointPath, LinkOption.NOFOLLOW_LINKS) || Files.size(checkpointPath) > DOCUMENT_CAP * 2L + 8192L)
            throw new IllegalStateException("Missing or oversized initial checkpoint");
        checkpoint = JsonParser.parseString(Files.readString(checkpointPath, StandardCharsets.UTF_8)).getAsJsonObject();
        if (!checkpoint.keySet().equals(new HashSet<>(Arrays.asList("request_sha256", "executable_sha256", "thin_sha256", "report_base_sha256", "current_function_id", "worker_pid", "engine_observed", "import_coverage", "completed"))) ||
            !value(checkpoint, "request_sha256").equals(requestHash) || !value(checkpoint, "executable_sha256").equals(executableHash) ||
            !value(checkpoint, "thin_sha256").equals(thinHash) || !value(checkpoint, "report_base_sha256").equals(reportBaseHash) || !value(checkpoint, "current_function_id").isEmpty() ||
            !checkpoint.has("worker_pid") || !checkpoint.get("worker_pid").isJsonPrimitive() ||
            !checkpoint.get("worker_pid").getAsJsonPrimitive().isNumber() || !checkpoint.get("worker_pid").getAsString().matches("[1-9][0-9]*") ||
            !checkpoint.has("engine_observed") || !checkpoint.get("engine_observed").isJsonPrimitive() ||
            !checkpoint.get("engine_observed").getAsJsonPrimitive().isBoolean() || checkpoint.get("engine_observed").getAsBoolean() ||
            !value(checkpoint, "import_coverage").equals("unknown"))
            throw new IllegalStateException("Initial checkpoint does not match this worker");
        completed = checkpoint.getAsJsonArray("completed");
        if (completed == null || !completed.isEmpty()) throw new IllegalStateException("Existing checkpoint must be recovered, not rerun");
        inspectRelocations();
        checkpoint.addProperty("engine_observed", true);
        checkpoint.addProperty("import_coverage", importReason.equals("IMPORT_RELOCATION_UNRESOLVED") ? "unresolved" : "unknown");
        // Prove the minimal terminal rows fit before starting any function.
        if (!fitsReport(reportBase, completed, null, reservationRows, 0)) throw new IOException("Minimal terminal results exceed document bound");
        saveCheckpoint();
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.setSimplificationStyle("decompile") || !decompiler.toggleCCode(true)) throw new IllegalStateException("Could not configure the fixed decompiler output");
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Could not initialise decompiler: " + decompiler.getLastMessage());
            for (int i = 0; i < planned.size(); i++) {
                monitor.checkCancelled();
                JsonObject requested = planned.get(i).getAsJsonObject();
                checkpoint.addProperty("current_function_id", value(requested, "function_request_id"));
                saveCheckpoint();
                JsonObject row;
                try { row = analyse(requested, decompiler, sources.get(0)); }
                catch (CancelledException cancelled) { throw cancelled; }
                catch (Exception error) {
                    println("PHAROS_FUNCTION_ERROR " + error.toString());
                    row = outcome(requested, "FAILED", "ENGINE_FAILED", "Engine failed.");
                }
                if (!fitsWithRemaining(row, i + 1)) row = outcome(requested, "FAILED", "OUTPUT_TOO_LARGE", "Too large.");
                if (!fitsWithRemaining(row, i + 1)) throw new IOException("Terminal results exceed document bound");
                completed.add(row); checkpoint.addProperty("current_function_id", ""); saveCheckpoint();
            }
        } finally { decompiler.dispose(); }
    }
}
