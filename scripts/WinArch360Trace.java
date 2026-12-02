// Static architecture evidence for the loader and extension only.
// @category WinArch
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class WinArch360Trace extends GhidraScript {
    private LinkedHashSet<Function> selected = new LinkedHashSet<>();
    private String quote(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
    private String refs(Address address, boolean select) throws Exception {
        StringBuilder out = new StringBuilder("[");
        ReferenceIterator iterator = currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (iterator.hasNext() && count < 40) {
            monitor.checkCancelled();
            Reference ref = iterator.next();
            Function owner = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (select && owner != null && !owner.isExternal() && selected.size() < 40) selected.add(owner);
            if (count++ > 0) out.append(',');
            out.append("{\"from\":").append(quote(ref.getFromAddress().toString()))
                .append(",\"type\":").append(quote(ref.getReferenceType().toString()))
                .append(",\"owner\":").append(owner == null ? "null" : quote(owner.getName()))
                .append(",\"owner_address\":")
                .append(owner == null ? "null" : quote(owner.getEntryPoint().toString())).append("}");
        }
        return out.append(']').toString();
    }
    private String functions(Collection<Function> functions) {
        StringBuilder out = new StringBuilder("[");
        int count = 0;
        for (Function fn : functions) {
            if (count++ > 0) out.append(',');
            out.append("{\"name\":").append(quote(fn.getName()))
                .append(",\"address\":").append(quote(fn.getEntryPoint().toString())).append("}");
            if (count >= 200) break;
        }
        return out.append(']').toString();
    }
    public void run() throws Exception {
        String name = currentProgram.getName();
        if (!name.equalsIgnoreCase("360Auto.exe") && !name.equalsIgnoreCase("360AutoExt.dll"))
            throw new IllegalArgumentException("This script excludes the protected core DLL.");
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) throw new IllegalArgumentException("Expected report path and optional function addresses");
        if (args.length == 2) {
            for (String seed : args[1].split(",")) {
                Address address = currentProgram.getAddressFactory().getAddress(seed);
                Function fn = address == null ? null : currentProgram.getFunctionManager().getFunctionAt(address);
                if (fn == null && address != null) {
                    // Explicit analyst-supplied code entry; changes only this temporary analysis DB.
                    if (disassemble(address))
                        fn = createFunction(address, "wa_review_" + seed);
                }
                if (fn != null && !fn.isExternal() && selected.size() < 40) selected.add(fn);
            }
        }
        String[] interesting = {
            "WinVerifyTrust", "LoadLibraryW", "LoadLibraryExW", "GetProcAddress",
            "VirtualProtect", "VirtualAlloc", "FlushInstructionCache",
            "Thread32", "SuspendThread", "ResumeThread", "GetThreadContext",
            "SetThreadContext", "ShellExecuteW", "GetModuleFileNameW", "PathAppendW",
            "CreateProcessW", "GetModuleHandleW", "copyright_by_mobot", "get_loader_version"
        };
        StringBuilder symbols = new StringBuilder("[");
        SymbolIterator allSymbols = currentProgram.getSymbolTable().getAllSymbols(true);
        int symbolCount = 0;
        while (allSymbols.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = allSymbols.next();
            boolean match = false;
            for (String term : interesting) if (symbol.getName().contains(term)) match = true;
            if (!match) continue;
            if (symbolCount++ > 0) symbols.append(',');
            symbols.append("{\"name\":").append(quote(symbol.getName()))
                .append(",\"address\":").append(quote(symbol.getAddress().toString()))
                .append(",\"references\":").append(refs(symbol.getAddress(), true)).append("}");
        }
        symbols.append(']');
        StringBuilder strings = new StringBuilder("[");
        DataIterator allData = currentProgram.getListing().getDefinedData(true);
        int stringCount = 0;
        while (allData.hasNext() && stringCount < 1500) {
            monitor.checkCancelled();
            Data data = allData.next();
            if (!data.hasStringValue()) continue;
            String value = String.valueOf(data.getValue());
            String lower = value.toLowerCase(Locale.ROOT);
            boolean match = false;
            for (String term : new String[]{".dll", ".exe", ".ini", ".json", ".dat", ".cfg",
                    ".log", ".tmp", "360auto", "mobot", "hook", "detour", "wintrust", "signature"})
                if (lower.contains(term)) match = true;
            if (!match) continue;
            boolean seed = lower.contains("360auto") || lower.contains("mobot") || lower.contains("detour");
            if (stringCount++ > 0) strings.append(',');
            strings.append("{\"address\":").append(quote(data.getAddress().toString()))
                .append(",\"value\":").append(quote(value.length() > 4096 ? value.substring(0,4096) : value))
                .append(",\"references\":").append(refs(data.getAddress(), seed)).append("}");
        }
        strings.append(']');
        AddressIterator entries = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (entries.hasNext() && selected.size() < 40) {
            Function fn = currentProgram.getFunctionManager().getFunctionAt(entries.next());
            if (fn != null && !fn.isExternal()) selected.add(fn);
        }
        // One caller layer helps connect API wrappers with startup while keeping the run bounded.
        ArrayList<Function> seeds = new ArrayList<>(selected);
        for (Function seed : seeds) {
            for (Function caller : seed.getCallingFunctions(monitor)) {
                if (!caller.isExternal() && selected.size() < 40) selected.add(caller);
            }
        }
        StringBuilder bodies = new StringBuilder("[");
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Decompiler open failed");
            int count = 0;
            for (Function fn : selected) {
                monitor.checkCancelled();
                if (count++ > 0) bodies.append(',');
                DecompileResults result = decompiler.decompileFunction(fn, 20, monitor);
                bodies.append("{\"name\":").append(quote(fn.getName()))
                    .append(",\"address\":").append(quote(fn.getEntryPoint().toString()))
                    .append(",\"callers\":").append(functions(fn.getCallingFunctions(monitor)))
                    .append(",\"callees\":").append(functions(fn.getCalledFunctions(monitor)))
                    .append(",\"code\":").append(result.decompileCompleted() && result.getDecompiledFunction()!=null
                        ? quote(result.getDecompiledFunction().getC()) : "null")
                    .append(",\"decompiler_message\":").append(quote(result.getErrorMessage())).append("}");
            }
        } finally { decompiler.dispose(); }
        bodies.append(']');
        String report = "{\"program\":" + quote(name) + ",\"image_base\":" +
            quote(currentProgram.getImageBase().toString()) + ",\"symbols\":" + symbols +
            ",\"strings\":" + strings + ",\"functions\":" + bodies +
            ",\"limitations\":\"Static references and bounded decompilation; no runtime execution.\"}";
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)) {
            writer.write(report);
        }
    }
}
