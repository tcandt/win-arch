// @category WinArch
// Bounded selected-function export. Never initiates whole-program analysis.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.*;
import com.google.gson.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class WinArchPcodeExport extends GhidraScript {
    private IdentityHashMap<Varnode, String> ids = new IdentityHashMap<>();
    private JsonArray nodes = new JsonArray();
    private String node(Varnode vn) {
        if (vn == null) return null;
        if (ids.containsKey(vn)) return ids.get(vn);
        String id = "n" + ids.size();
        ids.put(vn, id);
        JsonObject row = new JsonObject();
        row.addProperty("id", id);
        row.addProperty("size", vn.getSize());
        row.addProperty("space", vn.getAddress().getAddressSpace().getName());
        row.addProperty("offset", Long.toUnsignedString(vn.getOffset(), 16));
        row.addProperty("constant", vn.isConstant());
        if (vn instanceof VarnodeAST) {
            HighVariable high = ((VarnodeAST)vn).getHigh();
            if (high != null) row.addProperty("name", high.getName());
        }
        nodes.add(row);
        return id;
    }
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 4) throw new IllegalArgumentException("rva/max_ops/timeout/report required");
        long rva = Long.parseUnsignedLong(args[0].replaceFirst("^0[xX]", ""), 16);
        int max = Integer.parseInt(args[1]), timeout = Integer.parseInt(args[2]);
        Path report = Paths.get(args[3]);
        JsonObject data = new JsonObject();
        DecompInterface di = new DecompInterface();
        try {
            Address entry = currentProgram.getImageBase().addNoWrap(rva);
            if (currentProgram.getMemory().getBlock(entry) == null ||
                !currentProgram.getMemory().getBlock(entry).isExecute())
                throw new IllegalArgumentException("RVA must point into executable mapped memory");
            Function fn = getFunctionContaining(entry);
            if (fn == null) {
                disassemble(entry);
                fn = createFunction(entry, "wa_pcode_" + entry);
            }
            if (fn == null) throw new IllegalStateException("Cannot create selected function");
            data.addProperty("entry", fn.getEntryPoint().toString());
            data.addProperty("requested_address", entry.toString());
            data.addProperty("image_base", currentProgram.getImageBase().toString());
            data.addProperty("language", currentProgram.getLanguageID().toString());
            data.addProperty("function", fn.getName());
            if (!di.openProgram(currentProgram)) throw new IllegalStateException("Decompiler unavailable");
            DecompileResults result = di.decompileFunction(fn, timeout, monitor);
            data.addProperty("decompiler_message", result.getErrorMessage());
            if (!result.decompileCompleted() || result.getHighFunction() == null)
                throw new IllegalStateException("Selected function decompilation unavailable: " + result.getErrorMessage());
            HighFunction hf = result.getHighFunction();
            JsonArray blocks = new JsonArray(), ops = new JsonArray();
            int count = 0;
            boolean truncated = false;
            for (PcodeBlockBasic block : hf.getBasicBlocks()) {
                JsonObject b = new JsonObject();
                b.addProperty("id", block.getIndex());
                b.addProperty("start", block.getStart().toString());
                JsonArray incoming = new JsonArray(), outgoing = new JsonArray();
                for (int i = 0; i < block.getInSize(); i++) incoming.add(block.getIn(i).getIndex());
                for (int i = 0; i < block.getOutSize(); i++) outgoing.add(block.getOut(i).getIndex());
                b.add("incoming", incoming);
                b.add("outgoing", outgoing); // Ghidra: conditional out[0]=false, out[1]=true
                Iterator<PcodeOp> iterator = block.getIterator();
                while (iterator.hasNext()) {
                    PcodeOp op = iterator.next();
                    if (count++ >= max) { truncated = true; continue; }
                    JsonObject o = new JsonObject();
                    o.addProperty("id", op.getSeqnum().toString());
                    o.addProperty("block", block.getIndex());
                    o.addProperty("address", op.getSeqnum().getTarget().toString());
                    o.addProperty("opcode", op.getMnemonic());
                    o.addProperty("output", node(op.getOutput()));
                    JsonArray inputs = new JsonArray();
                    for (int i = 0; i < op.getNumInputs(); i++) inputs.add(node(op.getInput(i)));
                    o.add("inputs", inputs);
                    ops.add(o);
                }
                blocks.add(b);
            }
            data.add("nodes", nodes);
            data.add("operations", ops);
            data.add("blocks", blocks);
            data.addProperty("entry_block", hf.getBasicBlocks().get(0).getIndex());
            data.addProperty("operation_count", count);
            data.addProperty("truncated", truncated);
            data.addProperty("representation", "Ghidra high P-code SSA; decompiler-derived");
            data.addProperty("ok", true);
        } catch (Exception e) {
            data.addProperty("ok", false);
            data.addProperty("error", e.toString());
            try {
                String raw = report.toString() + ".raw.json";
                runScript("WinArchRawPcode.java", new String[] {args[0], "65536", args[1], raw});
                data.addProperty("ok", true);
                data.addProperty("mode", "raw_fallback");
                data.addProperty("raw_report", raw);
                data.addProperty("high_pcode_unavailable", e.toString());
            } catch (Exception rawError) { data.addProperty("raw_error", rawError.toString()); }
        } finally {
            di.dispose();
            Files.writeString(report, new GsonBuilder().setPrettyPrinting().create().toJson(data),
                              StandardCharsets.UTF_8);
        }
    }
}
