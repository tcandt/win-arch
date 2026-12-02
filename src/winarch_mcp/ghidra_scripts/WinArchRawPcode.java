// @category WinArch
// Instruction P-code does not require successful high-level decompilation.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.address.*;
import com.google.gson.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class WinArchRawPcode extends GhidraScript {
    private JsonObject vn(Varnode v) {
        if (v == null) return null;
        JsonObject n = new JsonObject();
        n.addProperty("size", v.getSize());
        n.addProperty("space", v.getAddress().getAddressSpace().getName());
        n.addProperty("offset", Long.toUnsignedString(v.getOffset(), 16));
        n.addProperty("constant", v.isConstant());
        return n;
    }
    public void run() throws Exception {
        String[] a = getScriptArgs();
        // RVA (or va:<address> for raw imports), limits, report, optional exact byte length.
        Address entry = a[0].startsWith("va:") ?
            currentProgram.getAddressFactory().getAddress(a[0].substring(3).replaceFirst("^0[xX]", "")) :
            currentProgram.getImageBase().add(Long.parseUnsignedLong(a[0].replaceFirst("^0[xX]", ""), 16));
        if (entry == null || !currentProgram.getMemory().contains(entry))
            throw new IllegalArgumentException("Selected address is not mapped.");
        int maxInstructions = Integer.parseInt(a[1]), maxOps = Integer.parseInt(a[2]);
        Path output = Paths.get(a[3]);
        int exact = a.length > 4 ? Integer.parseInt(a[4]) : 0;
        if (getInstructionAt(entry) == null) disassemble(entry);
        Function fn = getFunctionContaining(entry);
        if (fn == null && exact == 0) fn = createFunction(entry, "wa_raw_" + entry);
        AddressSetView body = exact > 0 ? new AddressSet(entry, entry.add(exact - 1)) :
            (fn == null ? new AddressSet(entry, entry) : fn.getBody());
        JsonArray instructions = new JsonArray(), ranges = new JsonArray();
        AddressRangeIterator ri = body.getAddressRanges();
        while (ri.hasNext()) {
            AddressRange r = ri.next();
            JsonObject j = new JsonObject();
            j.addProperty("start", r.getMinAddress().toString());
            j.addProperty("end_inclusive", r.getMaxAddress().toString());
            ranges.add(j);
        }
        StringBuilder assembly = new StringBuilder("; Provider-analyzed body only; discovery completeness unknown.\n");
        InstructionIterator it = currentProgram.getListing().getInstructions(body, true);
        int count = 0, bytes = 0, operations = 0;
        boolean instructionCut = false, pcodeCut = false;
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            if (count >= maxInstructions || bytes + ins.getLength() > 1048576) { instructionCut = true; break; }
            count++; bytes += ins.getLength();
            JsonObject row = new JsonObject();
            row.addProperty("address", ins.getAddress().toString());
            StringBuilder hex = new StringBuilder();
            for (byte b : ins.getBytes()) hex.append(String.format("%02x", b & 255));
            row.addProperty("hex", hex.toString());
            row.addProperty("assembly", ins.toString());
            assembly.append(ins.getAddress()).append("  ").append(hex).append("  ").append(ins).append("\n");
            JsonArray ops = new JsonArray();
            for (PcodeOp op : ins.getPcode()) {
                if (operations >= maxOps) { pcodeCut = true; continue; }
                operations++;
                JsonObject o = new JsonObject();
                o.addProperty("opcode", op.getMnemonic());
                o.add("output", vn(op.getOutput()));
                JsonArray input = new JsonArray();
                for (int i = 0; i < op.getNumInputs(); i++) input.add(vn(op.getInput(i)));
                o.add("inputs", input);
                ops.add(o);
            }
            row.add("pcode", ops);
            instructions.add(row);
        }
        JsonObject report = new JsonObject();
        report.addProperty("ok", count > 0);
        if (count == 0) report.addProperty("error", "No instructions in the selected analyzed body.");
        report.addProperty("representation", "raw instruction P-code, not SSA across instructions");
        report.addProperty("entry", entry.toString());
        report.addProperty("language", currentProgram.getLanguageID().toString());
        report.addProperty("image_base", currentProgram.getImageBase().toString());
        report.addProperty("instruction_count", count);
        report.addProperty("operation_count", operations);
        report.addProperty("complete_for_analyzed_body",
            count > 0 && !instructionCut && (exact == 0 || bytes == exact));
        report.addProperty("pcode_truncated", pcodeCut);
        report.addProperty("body_discovery", "provider_analyzed_extent; not proven full source function");
        report.add("body_ranges", ranges);
        report.add("instructions", instructions);
        Files.writeString(output, new GsonBuilder().setPrettyPrinting().create().toJson(report), StandardCharsets.UTF_8);
        Files.writeString(Paths.get(output.toString() + ".asm"), assembly.toString(), StandardCharsets.UTF_8);
    }
}
