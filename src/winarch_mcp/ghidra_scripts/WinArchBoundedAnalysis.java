// Scope the ephemeral analysis database; never change executable file bytes.
// @category WinArch
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;

public class WinArchBoundedAnalysis extends HeadlessScript {
    private void annotateStackProbe(Address seed, AddressSet allowed, JsonArray observations)
            throws Exception {
        // Exact x86 alloca-probe bytes, including the return and page-touch loop.
        // Apply only to a direct call near a selected seed. This changes analysis
        // metadata, never target instructions or runtime behavior.
        String hex = "518d4c24042bc81bc0f7d023c88bc42500f0ffff3bc8720a8bc159948b00890424c32d001000008500ebe9";
        byte[] signature = new byte[hex.length()/2];
        for (int i = 0; i < signature.length; i++)
            signature[i] = (byte)Integer.parseInt(hex.substring(i*2, i*2+2), 16);
        Instruction insn = getInstructionAt(seed);
        for (int n = 0; insn != null && n < 16 && insn.getAddress().subtract(seed) < 64;
                n++, insn = insn.getNext()) {
            if (!insn.getFlowType().isCall()) continue;
            for (Address target : insn.getFlows()) {
                if (!allowed.contains(target, target.add(signature.length-1))) continue;
                byte[] observed = new byte[signature.length];
                currentProgram.getMemory().getBytes(target, observed);
                if (!Arrays.equals(signature, observed)) continue;
                new DisassembleCommand(target, allowed, true).applyTo(currentProgram, monitor);
                Function helper = getFunctionAt(target);
                if (helper == null) helper = createFunction(target, "wa_alloca_probe_" + target);
                if (helper == null) continue;
                helper.setNoReturn(false);
                helper.setCallFixup("alloca_probe");
                JsonObject row = new JsonObject();
                row.addProperty("seed", seed.toString());
                row.addProperty("call_site", insn.getAddress().toString());
                row.addProperty("helper", target.toString());
                row.addProperty("matched_bytes", hex);
                row.addProperty("call_fixup", "alloca_probe");
                row.addProperty("authority", "exact_byte_signature_analyst_annotation");
                observations.add(row);
            }
        }
    }

    public void run() throws Exception {
        setHeadlessContinuationOption(HeadlessContinuationOption.ABORT_AND_DELETE);
        enableHeadlessAnalysis(false);
        String[] args = getScriptArgs();
        JsonObject scope = args.length > 1 ?
            JsonParser.parseString(Files.readString(Paths.get(args[1]))).getAsJsonObject() : new JsonObject();
        Map<String, String> options = getCurrentAnalysisOptionsAndValues(currentProgram);
        JsonObject receipt = new JsonObject();
        Map<String, String> changed = new TreeMap<>();
        for (String name : options.keySet()) {
            boolean disable = name.equals("Windows x86 PE Exception Handling") ||
                name.equals("Stack") || name.equals("Decompiler Parameter ID") ||
                name.equals("Non-Returning Functions - Discovered");
            boolean enable = name.toLowerCase().contains("rtti") ||
                name.equals("ASCII Strings") || name.equals("Scalar Operand References");
            if (disable || enable) {
                changed.put(name, options.get(name) + " -> " + (enable ? "true" : "false"));
                setAnalysisOption(currentProgram, name, enable ? "true" : "false");
            }
        }
        receipt.add("analysis_options_changed", new Gson().toJsonTree(changed));
        AddressSet allowed = new AddressSet();
        JsonArray blocks = new JsonArray();
        boolean restricted = scope.has("section_policy") && scope.getAsJsonArray("section_policy").size() > 0;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            JsonObject row = new JsonObject();
            row.addProperty("name", block.getName());
            row.addProperty("start", block.getStart().toString());
            row.addProperty("end", block.getEnd().toString());
            boolean selected = !restricted;
            if (restricted && block.getStart().getAddressSpace().equals(currentProgram.getImageBase().getAddressSpace())) {
                for (JsonElement element : scope.getAsJsonArray("section_policy")) {
                    JsonObject section = element.getAsJsonObject();
                    Address start = currentProgram.getImageBase().add(section.get("rva").getAsLong());
                    Address end = start.add(section.get("mapped_size").getAsLong()-1);
                    if (section.get("allowed").getAsBoolean() &&
                        block.getStart().compareTo(start) >= 0 && block.getEnd().compareTo(end) <= 0)
                        selected = true;
                }
            }
            row.addProperty("allowed", selected);
            row.addProperty("execute_before", block.isExecute());
            if (!selected) {
                block.setExecute(false);
                // Execute=false alone does not stop every data analyzer. Remove backing
                // bytes only in this temporary Program to enforce exclusion.
                if (block.isInitialized() && !block.isExternalBlock()) {
                    block = currentProgram.getMemory().convertToUninitialized(block);
                    row.addProperty("bytes_excluded_from_program", true);
                }
            } else if (block.isInitialized()) {
                allowed.add(block.getStart(), block.getEnd());
            }
            row.addProperty("execute_after", block.isExecute());
            blocks.add(row);
        }
        receipt.add("blocks", blocks);
        if (args.length > 0)
            Files.writeString(Paths.get(args[0]), new GsonBuilder().setPrettyPrinting().create().toJson(receipt));
        JsonArray seeded = new JsonArray();
        JsonArray stackProbes = new JsonArray();
        if (scope.has("seed_addresses")) for (JsonElement element : scope.getAsJsonArray("seed_addresses")) {
            monitor.checkCancelled();
            JsonObject seed = element.getAsJsonObject();
            Address address = currentProgram.getImageBase().add(seed.get("rva").getAsLong());
            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isInitialized() || !block.isExecute() || !allowed.contains(address))
                throw new IllegalArgumentException("Seed excluded by section policy: " + address);
            String name = seed.get("name").getAsString().replaceAll("[^A-Za-z0-9_]", "_");
            Function fn = getFunctionAt(address);
            boolean decoded = new DisassembleCommand(address, allowed, true).applyTo(currentProgram, monitor);
            if (decoded) annotateStackProbe(address, allowed, stackProbes);
            if (fn == null && seed.get("create_function").getAsBoolean() && decoded)
                fn = createFunction(address, name);
            JsonObject row = seed.deepCopy();
            row.addProperty("address", address.toString());
            row.addProperty("disassembled", decoded);
            row.addProperty("function_at_seed", fn != null);
            seeded.add(row);
        }
        receipt.add("seed_outcomes", seeded);
        receipt.add("stack_probe_fixups", stackProbes);
        receipt.addProperty("disk_target_modified", false);
        receipt.addProperty("completed", true);
        if (args.length > 0)
            Files.writeString(Paths.get(args[0]), new GsonBuilder().setPrettyPrinting().create().toJson(receipt));
        println("Bounded analysis: " + changed + "; section scope active=" + restricted);
        enableHeadlessAnalysis(true);
        setHeadlessContinuationOption(HeadlessContinuationOption.CONTINUE);
    }
}
