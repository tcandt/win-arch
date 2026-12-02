// @category WinArch
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import com.google.gson.*;

public class WinArchExportC extends GhidraScript {
    private Map<Function, Set<String>> apiLabels = new HashMap<>();
    private String group(Function fn) {
        StringBuilder labels = new StringBuilder(fn.getName().toLowerCase());
        for (String api : apiLabels.getOrDefault(fn, Collections.emptySet()))
            labels.append(" ").append(api.toLowerCase());
        for (Function callee : fn.getCalledFunctions(monitor))
            labels.append(" ").append(callee.getName().toLowerCase());
        String name = labels.toString();
        if (name.matches(".*(loadlibrary|getprocaddress|winverifytrust|createprocess).*")) return "loader_trust";
        if (name.matches(".*(shellexecute|accessibleobject|sendmessage|postmessage|uiautomation).*")) return "ui_automation";
        if (name.matches(".*(virtualprotect|flushinstructioncache|suspendthread|setwindowshook|threadcontext|pdh).*")) return "thread_hook";
        if (name.matches(".*(winhttp|internetopen|socket|connect|adaptersinfo).*")) return "network_api";
        if (name.matches(".*(bitblt|alphablend|createdxgi|gdip).*")) return "screen_capture";
        return "core_logic";
    }
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5) throw new IllegalArgumentException("Expected output/max/timeout/report/options");
        Path root = Paths.get(args[0]);
        Files.createDirectories(root);
        int max = Integer.parseInt(args[1]), timeout = Integer.parseInt(args[2]);
        String optionText = args[4].startsWith("@") ? Files.readString(Paths.get(args[4].substring(1))) :
            new String(Base64.getDecoder().decode(args[4]), StandardCharsets.UTF_8);
        JsonObject options = JsonParser.parseString(optionText).getAsJsonObject();
        if (options.has("analysis_receipt") && !options.get("analysis_receipt").isJsonNull()) {
            Path receiptPath = Paths.get(options.get("analysis_receipt").getAsString());
            if (!Files.isRegularFile(receiptPath) ||
                !JsonParser.parseString(Files.readString(receiptPath)).getAsJsonObject().get("completed").getAsBoolean())
                throw new IllegalStateException("Section/seed PreScript did not complete; refusing export.");
        }
        Set<String> selectors = new HashSet<>();
        Set<String> matchedSelectors = new HashSet<>();
        for (JsonElement e : options.getAsJsonArray("functions")) selectors.add(e.getAsString().toLowerCase());
        boolean selectSeeds = options.has("select_seed_addresses") &&
            options.get("select_seed_addresses").getAsBoolean();
        Map<Function, JsonObject> seedFunctions = new HashMap<>();
        JsonArray scopedSeedOutcomes = new JsonArray();
        AddressSet allowed = new AddressSet();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks())
            if (block.isInitialized() && block.isExecute()) allowed.add(block.getStart(), block.getEnd());
        int unresolvedSeeds = 0;
        if (options.has("seed_addresses")) for (JsonElement item : options.getAsJsonArray("seed_addresses")) {
            JsonObject seed = item.getAsJsonObject();
            Address address = currentProgram.getImageBase().add(seed.get("rva").getAsLong());
            JsonObject outcome = seed.deepCopy();
            outcome.addProperty("address", address.toString());
            Function owner = getFunctionAt(address);
            if (owner == null) owner = getFunctionContaining(address);
            if (owner == null && allowed.contains(address) && seed.get("create_function").getAsBoolean() &&
                    new DisassembleCommand(address, allowed, true).applyTo(currentProgram, monitor))
                owner = createFunction(address, seed.get("name").getAsString().replaceAll("[^A-Za-z0-9_]", "_"));
            if (owner == null || !allowed.contains(owner.getEntryPoint())) {
                outcome.addProperty("status", "unresolved");
                unresolvedSeeds++;
            } else {
                String label = seed.get("name").getAsString().replaceAll("[^A-Za-z0-9_]", "_");
                if (owner.getEntryPoint().equals(address))
                    owner.setName(label + "_" + address.toString(), SourceType.USER_DEFINED);
                seedFunctions.putIfAbsent(owner, seed);
                outcome.addProperty("status", "selected");
                outcome.addProperty("function_address", owner.getEntryPoint().toString());
            }
            scopedSeedOutcomes.add(outcome);
        }
        boolean selectApis = options.has("import_apis") && options.getAsJsonArray("import_apis").size() > 0;
        Set<Function> apiFunctions = new HashSet<>();
        JsonArray pointerReferences = new JsonArray();
        if (options.has("pointer_bindings")) for (JsonElement item : options.getAsJsonArray("pointer_bindings")) {
            monitor.checkCancelled();
            JsonObject binding = item.getAsJsonObject();
            Address slot = currentProgram.getImageBase().add(binding.get("slot_rva").getAsLong());
            String api = binding.get("name").getAsString();
            if (currentProgram.getMemory().getBlock(slot) == null) continue;
            // Analysis annotations only: preserve original pointer bytes and instruction boundaries.
            createLabel(slot, "wa_candidate_" + api.replaceAll("[^A-Za-z0-9_]", "_") +
                "_" + slot.toString(), false);
            setEOLComment(slot, "Captured pointer/name evidence [" +
                binding.get("confidence").getAsString() + "]: " +
                binding.get("dll").getAsString() + "!" + api +
                "; original import identity/use remains inferred.");
            JsonObject observed = binding.deepCopy();
            observed.addProperty("slot_address", slot.toString());
            JsonArray refs = new JsonArray();
            for (ghidra.program.model.symbol.Reference reference :
                    currentProgram.getReferenceManager().getReferencesTo(slot)) {
                JsonObject ref = new JsonObject();
                ref.addProperty("from", reference.getFromAddress().toString());
                ref.addProperty("type", reference.getReferenceType().toString());
                Function owner = getFunctionContaining(reference.getFromAddress());
                if (owner != null && !owner.isExternal()) {
                    ref.addProperty("function", owner.getEntryPoint().toString());
                    apiFunctions.add(owner);
                    apiLabels.computeIfAbsent(owner, ignored -> new TreeSet<>()).add(api);
                }
                refs.add(ref);
            }
            observed.add("references", refs);
            pointerReferences.add(observed);
        }
        JsonArray seeded = new JsonArray();
        for (JsonElement e : options.getAsJsonArray("extra_entries")) {
            String addressText = e.getAsString().replaceFirst("^0[xX]", "");
            Address address = currentProgram.getAddressFactory().getAddress(addressText);
            JsonObject seed = new JsonObject();
            seed.addProperty("address", addressText);
            Function fn = address == null ? null : getFunctionAt(address);
            if (fn == null && address != null && currentProgram.getMemory().getBlock(address) != null &&
                currentProgram.getMemory().getBlock(address).isExecute() && disassemble(address)) {
                fn = createFunction(address, "wa_review_" + addressText);
            }
            seed.addProperty("created_or_existing", fn != null);
            seeded.add(seed);
        }
        long deadline = System.nanoTime() + options.get("budget_seconds").getAsLong() * 1_000_000_000L;
        JsonArray rows = new JsonArray();
        int eligible = 0, attempted = 0, emitted = 0, failed = 0, external = 0;
        String stop = "inventory_exhausted";
        StringBuilder header = new StringBuilder(
            "/* Ghidra approximate declarations, unresolved types; not an SDK or buildable source. */\n");
        List<Function> ordered = new ArrayList<>();
        FunctionIterator discovered = currentProgram.getFunctionManager().getFunctions(true);
        while (discovered.hasNext()) ordered.add(discovered.next());
        boolean prioritize = options.has("prioritize_api_groups") &&
            options.get("prioritize_api_groups").getAsBoolean();
        Map<Function, String> groups = new HashMap<>();
        Map<String, Integer> groupCounts = new TreeMap<>();
        for (Function fn : ordered) {
            if (fn.isExternal()) continue;
            monitor.checkCancelled();
            String category = group(fn);
            groups.put(fn, category);
            groupCounts.put(category, groupCounts.getOrDefault(category, 0) + 1);
        }
        if (prioritize) ordered.sort(Comparator.comparingInt((Function fn) ->
            !groups.getOrDefault(fn, "core_logic").equals("core_logic") ? 0 :
            fn.getName().equals("copyright_by_mobot") ? 1 :
            fn.getName().startsWith("Unwind") ? 3 : 2)
            .thenComparing(fn -> fn.getEntryPoint()));
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Decompiler unavailable");
            Iterator<Function> iterator = ordered.iterator();
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                Function fn = iterator.next();
                if (fn.isExternal()) { external++; continue; }
                if (selectSeeds && !seedFunctions.containsKey(fn)) continue;
                if (!allowed.contains(fn.getEntryPoint())) continue;
                if (selectApis && !apiFunctions.contains(fn)) continue;
                String address = fn.getEntryPoint().toString();
                if (!selectors.isEmpty() && !selectors.contains(fn.getName().toLowerCase()) &&
                    !selectors.contains(address.toLowerCase()) &&
                    !selectors.contains("0x" + address.toLowerCase())) continue;
                for (String key : new String[] {fn.getName().toLowerCase(), address.toLowerCase(),
                        "0x" + address.toLowerCase()})
                    if (selectors.contains(key)) matchedSelectors.add(key);
                eligible++;
                if (attempted >= max) { stop = "function_limit"; continue; }
                if (System.nanoTime() > deadline) { stop = "time_budget"; continue; }
                attempted++;
                JsonObject row = new JsonObject();
                row.addProperty("address", address);
                row.addProperty("name", fn.getName());
                String category = groups.get(fn);
                row.addProperty("group", category);
                JsonObject seedInfo = seedFunctions.get(fn);
                if (seedInfo != null) row.add("seed", seedInfo);
                row.add("matched_api_candidates", new Gson().toJsonTree(
                    apiLabels.getOrDefault(fn, Collections.emptySet())));
                DecompileResults result = decompiler.decompileFunction(fn, timeout, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    row.addProperty("status", "unavailable");
                    row.addProperty("reason", result.getErrorMessage());
                    try {
                        Path raw = root.resolve("fallback_" + address + ".pcode.json");
                        String rva = Long.toUnsignedString(
                            fn.getEntryPoint().subtract(currentProgram.getImageBase()), 16);
                        runScript("WinArchRawPcode.java", new String[] {rva, "65536", "16384", raw.toString()});
                        row.addProperty("raw_pcode", raw.toString());
                        row.addProperty("assembly", raw.toString() + ".asm");
                        row.addProperty("fallback_status", "raw_ir_available_high_decompiler_failed");
                    } catch (Exception rawError) { row.addProperty("fallback_error", rawError.toString()); }
                    failed++;
                } else {
                    String safe = fn.getName().replaceAll("[^A-Za-z0-9_.-]", "_");
                    if (safe.length() > 100) safe = safe.substring(0, 100);
                    String folder = category;
                    if (seedInfo != null) {
                        String requested = seedInfo.get("class_name").getAsString();
                        if (requested.isEmpty()) requested = seedInfo.get("subsystem").getAsString();
                        folder = requested.replaceAll("[^A-Za-z0-9_.-]", "_");
                        if (folder.isEmpty() || folder.equals(".") || folder.equals("..")) folder = "seeded_logic";
                        if (folder.length() > 80) folder = folder.substring(0, 80);
                        int budget = Math.max(30, 240-root.toString().length()-address.length()-10);
                        int folderBudget = Math.max(12, Math.min(40, budget/2));
                        if (folder.length() > folderBudget) folder = folder.substring(0, folderBudget);
                        int nameBudget = Math.max(12, budget-folder.length());
                        if (safe.length() > nameBudget) safe = safe.substring(0, nameBudget);
                    }
                    Path out = root.resolve(folder).resolve(address + "_" + safe + ".c");
                    Files.createDirectories(out.getParent());
                    Files.writeString(out, "/* Ghidra approximation; not original source.\n" +
                        "Address: " + address + "; group inferred from direct API/name labels.\n" +
                        "Decompiler warnings and undefined types are retained. */\n\n" +
                        result.getDecompiledFunction().getC(), StandardCharsets.UTF_8);
                    row.addProperty("status", "exported");
                    row.addProperty("file", root.relativize(out).toString().replace('\\', '/'));
                    header.append("/* ").append(address).append(" */\n")
                        .append(result.getDecompiledFunction().getSignature()).append(";\n");
                    emitted++;
                }
                rows.add(row);
            }
        } finally { decompiler.dispose(); }
        JsonObject report = new JsonObject();
        report.addProperty("ok", true);
        report.addProperty("module", currentProgram.getName());
        report.addProperty("image_base", currentProgram.getImageBase().toString());
        report.addProperty("inventory_eligible", eligible);
        report.addProperty("external_skipped", external);
        report.addProperty("attempted", attempted);
        report.addProperty("emitted", emitted);
        report.addProperty("failed", failed);
        report.addProperty("unattempted", eligible - attempted);
        report.addProperty("stop_reason", stop);
        JsonArray unmatched = new JsonArray();
        for (String selector : selectors) if (!matchedSelectors.contains(selector)) unmatched.add(selector);
        report.add("unresolved_selectors", unmatched);
        report.addProperty("complete_for_selected_inventory",
            attempted == eligible && failed == 0 && unmatched.size() == 0 &&
                (!selectApis || !apiFunctions.isEmpty()) &&
                (!selectSeeds || (!seedFunctions.isEmpty() && unresolvedSeeds == 0)));
        report.addProperty("source_equivalence", "unknown");
        report.addProperty("selection_strategy", selectSeeds ? "explicit_rtti_string_seed_functions" :
            selectApis ? "observed_xrefs_to_original_runtime_pointer_slots" :
            prioritize ? "direct_api_groups_then_export_then_other" : "address_order_or_explicit");
        report.add("requested_import_apis", options.has("import_apis") ? options.get("import_apis") : new JsonArray());
        report.add("runtime_pointer_references", pointerReferences);
        report.addProperty("runtime_pointer_candidate_count", pointerReferences.size());
        report.addProperty("api_xref_function_count", apiFunctions.size());
        report.addProperty("business_recovery_established", selectApis && emitted > 0);
        Set<String> matchedApis = new TreeSet<>();
        Set<String> pointerApis = new TreeSet<>();
        for (Set<String> labels : apiLabels.values()) matchedApis.addAll(labels);
        for (JsonElement item : pointerReferences)
            pointerApis.add(item.getAsJsonObject().get("name").getAsString());
        JsonArray missingPointers = new JsonArray(), noFunctionXrefs = new JsonArray();
        if (options.has("import_apis")) for (JsonElement item : options.getAsJsonArray("import_apis")) {
            String name = item.getAsString();
            if (!pointerApis.contains(name)) missingPointers.add(name);
            else if (!matchedApis.contains(name)) noFunctionXrefs.add(name);
        }
        report.add("requested_apis_without_pointer_match", missingPointers);
        report.add("requested_apis_without_function_xref", noFunctionXrefs);
        report.add("inventory_group_counts", new Gson().toJsonTree(groupCounts));
        report.add("explicit_seeds", seeded);
        report.add("scoped_seed_outcomes", scopedSeedOutcomes);
        report.addProperty("unresolved_seed_count", unresolvedSeeds);
        report.addProperty("seed_selected_function_count", seedFunctions.size());
        report.addProperty("seeded_pseudocode_exported", selectSeeds && emitted > 0);
        report.add("functions", rows);
        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        Files.writeString(root.resolve("index.json"), gson.toJson(report), StandardCharsets.UTF_8);
        Files.writeString(root.resolve("functions.h"), header.toString(), StandardCharsets.UTF_8);
        Files.writeString(Paths.get(args[3]), gson.toJson(report), StandardCharsets.UTF_8);
    }
}
