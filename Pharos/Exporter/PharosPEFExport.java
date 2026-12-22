// Local PEF analysis. The input is a private snapshot; no specimen is executed.
import com.google.gson.*;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class PharosPEFExport extends GhidraScript {
    private String digest(FileBytes file) throws Exception {
        MessageDigest hash = MessageDigest.getInstance("SHA-256"); byte[] buffer = new byte[65536];
        for (long p = 0; p < file.getSize();) {
            monitor.checkCancelled(); int n = (int)Math.min(buffer.length,file.getSize()-p);
            if (file.getOriginalBytes(p,buffer,0,n) != n) throw new IOException("Short read of original PEF bytes");
            hash.update(buffer,0,n); p += n;
        }
        StringBuilder s = new StringBuilder(); for (byte b : hash.digest()) s.append(String.format(Locale.ROOT,"%02x",b & 255));
        return s.toString();
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 6 || !args[1].matches("[0-9a-f]{64}") || !args[4].startsWith("name:") ||
            !Arrays.asList("PowerPC:BE:32:default","68000:BE:32:default").contains(args[2]) ||
            !currentProgram.getLanguageID().toString().equals(args[2]) ||
            !currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals("default") ||
            !System.getProperty("java.version").equals("25.0.5.1") || !System.getProperty("os.arch").equals("aarch64") ||
            !Files.isSameFile(Paths.get(args[5]),Paths.get(System.getProperty("java.home"))))
            throw new IllegalArgumentException("PEF worker identity mismatch");
        List<FileBytes> originals = currentProgram.getMemory().getAllFileBytes();
        if (originals.size()!=1 || !digest(originals.get(0)).equals(args[1])) throw new IOException("Imported PEF bytes do not match the selected file");
        FileBytes original = originals.get(0);
        List<Function> functions = new ArrayList<>();
        if (!args[3].isEmpty()) {
            if (!args[3].matches("[0-9a-f]{1,16}")) throw new IllegalArgumentException("Invalid analysis address");
            Address address = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(args[3],16));
            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isInitialized() || !block.isExecute()) throw new IllegalArgumentException("Address is not in an executable PEF section");
            Function function = getFunctionAt(address);
            if (function == null) {
                if (getFunctionContaining(address) != null || !disassemble(address)) throw new IllegalArgumentException("Address is not a function entry");
                function = createFunction(address,null);
            }
            if (function == null) throw new IllegalArgumentException("Could not create a function at the selected address");
            functions.add(function);
        } else {
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) functions.add(function);
        }
        JsonObject report = new JsonObject();
        report.addProperty("format","PEF"); report.addProperty("specimen",args[4].substring(5)); report.addProperty("input_sha256",args[1]);
        report.addProperty("language",args[2]); report.addProperty("compiler_spec","default");
        report.addProperty("limitations","Experimental reconstructed C. Import and relocation coverage has not been established; Ghidra may not discover every function.");
        int unresolved = 0, unknown = 0;
        Iterator<Relocation> relocations = currentProgram.getRelocationTable().getRelocations();
        while (relocations.hasNext()) {
            monitor.checkCancelled(); Relocation relocation = relocations.next();
            Relocation.Status status = relocation.getStatus();
            if (status == Relocation.Status.UNSUPPORTED || status == Relocation.Status.FAILURE || status == Relocation.Status.PARTIAL) unresolved++;
            else if (status == Relocation.Status.UNKNOWN) unknown++;
            if (status == Relocation.Status.UNSUPPORTED || status == Relocation.Status.FAILURE || status == Relocation.Status.PARTIAL || status == Relocation.Status.UNKNOWN)
                println("PHAROS_PEF_RELOCATION address="+relocation.getAddress()+" type="+relocation.getType()+" status="+status+" symbol="+String.valueOf(relocation.getSymbolName()));
        }
        report.addProperty("unresolved_relocations",unresolved); report.addProperty("unknown_relocations",unknown);
        JsonArray rows = new JsonArray(); report.add("functions",rows);
        long outputSize = new Gson().toJson(report).getBytes(StandardCharsets.UTF_8).length + 4096L;
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.toggleCCode(true) || !decompiler.openProgram(currentProgram)) throw new IOException("Could not initialise decompiler");
            for (Function function : functions) {
                monitor.checkCancelled(); println("PHAROS_FUNCTION " + function.getName());
                Address entry = function.getEntryPoint(); MemoryBlock block = currentProgram.getMemory().getBlock(entry);
                if (block == null || !block.isExecute() || !block.isInitialized()) continue;
                JsonObject row = new JsonObject(); row.addProperty("name",function.getName());
                row.addProperty("analysis_entry","0x"+Long.toUnsignedString(entry.getOffset(),16));
                AddressSourceInfo source = currentProgram.getMemory().getAddressSourceInfo(entry);
                long offset = source == null ? -1 : source.getFileOffset();
                if (offset >= 0 && offset < original.getSize()) row.addProperty("original_file_offset","0x"+Long.toHexString(offset));
                else row.add("original_file_offset",JsonNull.INSTANCE);
                DecompileResults result = decompiler.decompileFunction(function,0,monitor); monitor.checkCancelled();
                String c = result.decompileCompleted() && result.getDecompiledFunction()!=null ? result.getDecompiledFunction().getC() : "";
                boolean hasC = c != null && !c.isEmpty();
                row.addProperty("status",hasC ? "INCOMPLETE" : "FAILED"); row.addProperty("c",hasC ? c : "");
                row.addProperty("diagnostic",hasC ? (unresolved > 0 ? "Ghidra reported unsupported or failed relocations; complete import coverage is unknown." : "Import and relocation coverage is unknown.") : "The decompiler did not produce C for this function.");
                outputSize += new Gson().toJson(row).getBytes(StandardCharsets.UTF_8).length + 128L;
                if (outputSize > 16*1024*1024) throw new IOException("PEF result exceeds 16 MiB; choose a single address instead");
                rows.add(row);
            }
        } finally { decompiler.dispose(); }
        Path destination = Paths.get(args[0]); Path tmp = Files.createTempFile(destination.getParent(),".pharos-pef-",".tmp");
        try {
            Files.writeString(tmp,new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create().toJson(report),StandardCharsets.UTF_8);
            Files.move(tmp,destination,StandardCopyOption.ATOMIC_MOVE);
        } finally { Files.deleteIfExists(tmp); }
    }
}
