// Ghidra post-analysis query used by WinArch-MCP. Runs inside Ghidra, not the target.
// @category WinArch
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class WinArchQuery extends GhidraScript {
    private String quote(String value) {
        StringBuilder text = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') text.append('\\').append(c);
            else if (c < 32) text.append(String.format("\\u%04x", (int)c));
            else text.append(c);
        }
        return text.append('"').toString();
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 7 && args[0].equals("export_c")) {
            runScript("WinArchExportC.java", new String[] {args[5], args[3], args[6], args[4], args[1]});
            return;
        }
        if (args.length != 5) throw new IllegalArgumentException("Expected operation/query/offset/limit/report");
        String operation = args[0];
        String query = args[1].equals("-") ? "" :
            new String(Base64.getDecoder().decode(args[1]), StandardCharsets.UTF_8);
        int offset = Integer.parseInt(args[2]);
        int limit = Integer.parseInt(args[3]);
        StringBuilder payload = new StringBuilder();
        try {
            if (operation.equals("pseudocode")) {
                Function selected = null;
                try {
                    Address address = currentProgram.getAddressFactory().getAddress(query);
                    if (address != null)
                        selected = currentProgram.getFunctionManager().getFunctionContaining(address);
                } catch (IllegalArgumentException ignored) { }
                if (selected == null) {
                    FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
                    while (functions.hasNext()) {
                        monitor.checkCancelled();
                        Function fn = functions.next();
                        if (fn.getName().equals(query)) {
                            if (selected != null) throw new IllegalArgumentException("Ambiguous function name; use address");
                            selected = fn;
                        }
                    }
                }
                if (selected == null) throw new IllegalArgumentException("Function not found");
                DecompInterface decompiler = new DecompInterface();
                try {
                    if (!decompiler.openProgram(currentProgram))
                        throw new IllegalStateException("Cannot open program in decompiler");
                    DecompileResults result = decompiler.decompileFunction(selected, 60, monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                        throw new IllegalStateException(result.getErrorMessage());
                    payload.append("{\"ok\":true,\"address\":").append(quote(selected.getEntryPoint().toString()))
                        .append(",\"name\":").append(quote(selected.getName()))
                        .append(",\"pseudocode\":").append(quote(result.getDecompiledFunction().getC())).append("}");
                } finally { decompiler.dispose(); }
            } else {
                StringBuilder rows = new StringBuilder();
                int matched = 0, emitted = 0;
                if (operation.equals("functions")) {
                    FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
                    while (functions.hasNext()) {
                        monitor.checkCancelled();
                        Function fn = functions.next();
                        if (!fn.getName().contains(query)) continue;
                        if (matched++ < offset) continue;
                        if (emitted == limit) break;
                        if (emitted++ > 0) rows.append(',');
                        rows.append("{\"address\":").append(quote(fn.getEntryPoint().toString()))
                            .append(",\"name\":").append(quote(fn.getName())).append("}");
                    }
                } else if (operation.equals("strings")) {
                    DataIterator data = currentProgram.getListing().getDefinedData(true);
                    while (data.hasNext()) {
                        monitor.checkCancelled();
                        Data item = data.next();
                        if (!item.hasStringValue()) continue;
                        String value = String.valueOf(item.getValue());
                        if (!value.contains(query)) continue;
                        if (matched++ < offset) continue;
                        if (emitted == limit) break;
                        if (emitted++ > 0) rows.append(',');
                        rows.append("{\"address\":").append(quote(item.getAddress().toString()))
                            .append(",\"value\":").append(quote(value)).append("}");
                    }
                } else if (operation.equals("references")) {
                    java.util.LinkedHashMap<Address, String> targets = new java.util.LinkedHashMap<>();
                    try {
                        Address address = currentProgram.getAddressFactory().getAddress(query);
                        if (address != null) targets.put(address, query);
                    } catch (IllegalArgumentException ignored) { }
                    SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
                    while (symbols.hasNext()) {
                        monitor.checkCancelled();
                        Symbol symbol = symbols.next();
                        if (symbol.getName().toLowerCase().contains(query.toLowerCase()))
                            targets.put(symbol.getAddress(), symbol.getName());
                    }
                    outer:
                    for (java.util.Map.Entry<Address, String> target : targets.entrySet()) {
                        ReferenceIterator references = currentProgram.getReferenceManager()
                            .getReferencesTo(target.getKey());
                        while (references.hasNext()) {
                            monitor.checkCancelled();
                            Reference reference = references.next();
                            if (matched++ < offset) continue;
                            if (emitted == limit) break outer;
                            if (emitted++ > 0) rows.append(',');
                            Function owner = currentProgram.getFunctionManager()
                                .getFunctionContaining(reference.getFromAddress());
                            rows.append("{\"from\":").append(quote(reference.getFromAddress().toString()))
                                .append(",\"to\":").append(quote(reference.getToAddress().toString()))
                                .append(",\"target_name\":").append(quote(target.getValue()))
                                .append(",\"type\":").append(quote(reference.getReferenceType().toString()))
                                .append(",\"function\":").append(owner == null ? "null" : quote(owner.getName()))
                                .append(",\"function_address\":")
                                .append(owner == null ? "null" : quote(owner.getEntryPoint().toString())).append("}");
                        }
                    }
                } else throw new IllegalArgumentException("Unsupported operation");
                payload.append("{\"ok\":true,\"rows\":[").append(rows).append("],\"offset\":").append(offset)
                    .append(",\"next_offset\":").append(matched > offset + limit ? String.valueOf(offset + limit) : "null")
                    .append(",\"coverage\":\"Ghidra analyzed inventory\"}");
            }
        } catch (Exception error) {
            payload.setLength(0);
            payload.append("{\"ok\":false,\"error\":").append(quote(error.toString())).append("}");
        }
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(args[4]), StandardCharsets.UTF_8)) {
            writer.write(payload.toString());
        }
    }
}
