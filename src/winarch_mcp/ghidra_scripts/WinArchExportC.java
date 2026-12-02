// @category WinArch
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.symbol.*;
import java.io.BufferedWriter;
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

    private String classifyFunction(Function fn, Set<Address> exportedEntries) {
        if (fn.isExternal()) return "external";
        if (fn.isThunk()) return "thunk";
        if (exportedEntries.contains(fn.getEntryPoint())) return "export_or_entry";
        String n = fn.getName();
        if (n.startsWith("__") || n.startsWith("_crt") || n.startsWith("_RTC") ||
            n.startsWith("Unwind") || n.startsWith("__security_") || n.startsWith("__scrt_")) {
            return "runtime_candidate";
        }
        return "user_candidate";
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5) throw new IllegalArgumentException("Expected output/max/timeout/report/options");
        Path root = Paths.get(args[0]);
        Files.createDirectories(root);
        // max == 0 means UNLIMITED (full decompilation within time budget)
        int max = Integer.parseInt(args[1]);
        boolean unlimited = (max <= 0);
        int timeout = Integer.parseInt(args[2]);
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
            createLabel(slot, "wa_candidate_" + api.replaceAll("[^A-Za-z0-9_]", "_") +
                "_" + slot.toString(), false);
            setEOLComment(slot, "Captured pointer/name evidence [" +
                binding.get("confidence").getAsString() + "]: " +
                binding.get("dll").getAsString() + "!" + api +
                "; original import identity/use remains inferred.");
            JsonObject observed = binding.deepCopy();
            observed.addProperty("slot_address", slot.toString());
            JsonArray refs = new JsonArray();
            for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(slot)) {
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

        Set<Address> exportedEntries = new HashSet<>();
        AddressIterator extPts = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (extPts.hasNext()) exportedEntries.add(extPts.next());

        long budgetSecs = options.has("budget_seconds") ? options.get("budget_seconds").getAsLong() : 300L;
        long deadline = System.nanoTime() + budgetSecs * 1_000_000_000L;

        List<Function> ordered = new ArrayList<>();
        FunctionIterator discovered = currentProgram.getFunctionManager().getFunctions(true);
        while (discovered.hasNext()) ordered.add(discovered.next());
        int totalDiscovered = ordered.size();

        boolean prioritize = options.has("prioritize_api_groups") &&
            options.get("prioritize_api_groups").getAsBoolean();
        Map<Function, String> groups = new HashMap<>();
        Map<Function, String> categories = new HashMap<>();
        Map<String, Integer> groupCounts = new TreeMap<>();
        for (Function fn : ordered) {
            monitor.checkCancelled();
            String cat = classifyFunction(fn, exportedEntries);
            categories.put(fn, cat);
            if (!fn.isExternal()) {
                String category = group(fn);
                groups.put(fn, category);
                groupCounts.put(category, groupCounts.getOrDefault(category, 0) + 1);
            }
        }

        // Prioritize exported/entry and user functions ahead of runtime boilerplate and thunks
        ordered.sort(Comparator.comparingInt((Function fn) -> {
            String cat = categories.getOrDefault(fn, "user_candidate");
            if (seedFunctions.containsKey(fn)) return 0;
            if (prioritize && !groups.getOrDefault(fn, "core_logic").equals("core_logic")) return 1;
            if (cat.equals("export_or_entry")) return 2;
            if (cat.equals("user_candidate")) return 3;
            if (cat.equals("thunk")) return 4;
            if (cat.equals("runtime_candidate")) return 5;
            return 6;
        }).thenComparing(Function::getEntryPoint));

        JsonArray fullInventory = new JsonArray();
        JsonArray statusMatrix = new JsonArray();
        JsonArray failureRows = new JsonArray();
        JsonArray rows = new JsonArray();

        Map<String, String> resumeCompleted = new HashMap<>();
        if (options.has("resume_completed") && options.get("resume_completed").isJsonObject()) {
            for (Map.Entry<String, JsonElement> entry : options.getAsJsonObject("resume_completed").entrySet()) {
                if (entry.getValue().isJsonPrimitive()) {
                    resumeCompleted.put(entry.getKey().toLowerCase(), entry.getValue().getAsString());
                }
            }
        }
        Path runParent = Paths.get(args[3]).getParent();
        Path checkpointPath = runParent.resolve("DECOMPILATION_CHECKPOINT.jsonl");

        int eligible = 0, attempted = 0, emitted = 0, resumed = 0, failed = 0, timedOut = 0, external = 0, thunks = 0, skippedPolicy = 0;
        String stop = "inventory_exhausted";
        StringBuilder header = new StringBuilder(
            "/* Ghidra approximate declarations, unresolved types; not an SDK or buildable source. */\n");
        Address imageBase = currentProgram.getImageBase();

        DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter cpWriter = Files.newBufferedWriter(
                checkpointPath, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Decompiler unavailable");
            for (Function fn : ordered) {
                monitor.checkCancelled();
                String address = fn.getEntryPoint().toString();
                long rvaLong = fn.getEntryPoint().subtract(imageBase);
                String rvaHex = "0x" + Long.toUnsignedString(rvaLong, 16);
                long bodySize = fn.getBody() != null ? fn.getBody().getNumAddresses() : 0L;
                String endAddr = fn.getBody() != null && fn.getBody().getMaxAddress() != null
                    ? fn.getBody().getMaxAddress().toString() : address;
                String fnCat = categories.getOrDefault(fn, "user_candidate");
                String fnGroup = groups.getOrDefault(fn, "external");
                MemoryBlock memBlk = currentProgram.getMemory().getBlock(fn.getEntryPoint());
                String secName = memBlk != null ? memBlk.getName() : null;

                // Build COMPLETE uncapped inventory entry for EVERY discovered function
                JsonObject inv = new JsonObject();
                inv.addProperty("address", address);
                inv.addProperty("rva", rvaHex);
                if (secName != null) inv.addProperty("section", secName);
                inv.addProperty("end_address", endAddr);
                inv.addProperty("size", bodySize);
                inv.addProperty("name", fn.getName());
                inv.addProperty("calling_convention", fn.getCallingConventionName());
                inv.addProperty("signature", fn.getPrototypeString(false, false));
                inv.addProperty("return_type", fn.getReturnType() != null ? fn.getReturnType().getDisplayName() : "unknown");
                inv.addProperty("is_external", fn.isExternal());
                inv.addProperty("is_thunk", fn.isThunk());
                inv.addProperty("category", fnCat);
                inv.addProperty("group", fnGroup);

                JsonArray paramsArr = new JsonArray();
                for (Parameter p : fn.getParameters()) {
                    JsonObject po = new JsonObject();
                    po.addProperty("name", p.getName());
                    po.addProperty("type", p.getDataType() != null ? p.getDataType().getDisplayName() : "unknown");
                    paramsArr.add(po);
                }
                inv.add("parameters", paramsArr);

                JsonArray callersArr = new JsonArray();
                int cc = 0;
                for (Function caller : fn.getCallingFunctions(monitor)) {
                    if (cc++ >= 32) break;
                    callersArr.add(caller.getEntryPoint().toString());
                }
                inv.add("callers", callersArr);

                JsonArray calleesArr = new JsonArray();
                int ce = 0;
                for (Function callee : fn.getCalledFunctions(monitor)) {
                    if (ce++ >= 32) break;
                    calleesArr.add(callee.getEntryPoint().toString());
                }
                inv.add("callees", calleesArr);

                int xrefCount = 0;
                ReferenceIterator refIt = currentProgram.getReferenceManager().getReferencesTo(fn.getEntryPoint());
                while (refIt.hasNext()) { refIt.next(); xrefCount++; }
                inv.addProperty("xref_to_count", xrefCount);

                String funcStatus;
                String statusReason = null;
                String outRelFile = null;

                if (fn.isExternal()) {
                    external++;
                    funcStatus = "EXTERNAL";
                } else if (selectSeeds && !seedFunctions.containsKey(fn)) {
                    skippedPolicy++;
                    funcStatus = "SKIPPED_BY_POLICY";
                    statusReason = "not_in_seed_selection";
                } else if (!allowed.contains(fn.getEntryPoint())) {
                    skippedPolicy++;
                    funcStatus = "SKIPPED_BY_POLICY";
                    statusReason = "outside_allowed_executable_sections";
                } else if (selectApis && !apiFunctions.contains(fn)) {
                    skippedPolicy++;
                    funcStatus = "SKIPPED_BY_POLICY";
                    statusReason = "not_in_api_selection";
                } else if (!selectors.isEmpty() && !selectors.contains(fn.getName().toLowerCase()) &&
                    !selectors.contains(address.toLowerCase()) &&
                    !selectors.contains("0x" + address.toLowerCase())) {
                    skippedPolicy++;
                    funcStatus = "SKIPPED_BY_POLICY";
                    statusReason = "not_in_function_selectors";
                } else {
                    for (String key : new String[] {fn.getName().toLowerCase(), address.toLowerCase(),
                            "0x" + address.toLowerCase()})
                        if (selectors.contains(key)) matchedSelectors.add(key);
                    eligible++;
                    if (fn.isThunk()) thunks++;
                    if (!unlimited && attempted >= max) {
                        stop = "function_limit";
                        funcStatus = "NOT_ATTEMPTED";
                        statusReason = "function_limit";
                    } else if (System.nanoTime() > deadline) {
                        stop = "time_budget";
                        funcStatus = "NOT_ATTEMPTED";
                        statusReason = "time_budget";
                    } else if (resumeCompleted.containsKey(address.toLowerCase()) || resumeCompleted.containsKey(rvaHex.toLowerCase())) {
                        String prevFile = resumeCompleted.containsKey(address.toLowerCase())
                            ? resumeCompleted.get(address.toLowerCase())
                            : resumeCompleted.get(rvaHex.toLowerCase());
                        attempted++;
                        resumed++;
                        emitted++;
                        funcStatus = fn.isThunk() ? "THUNK" : "DECOMPILED";
                        outRelFile = prevFile;
                        inv.addProperty("resumed_from_checkpoint", true);
                        JsonObject row = new JsonObject();
                        row.addProperty("address", address);
                        row.addProperty("rva", rvaHex);
                        row.addProperty("size", bodySize);
                        row.addProperty("name", fn.getName());
                        row.addProperty("category", fnCat);
                        row.addProperty("group", fnGroup);
                        row.addProperty("status", "exported");
                        row.addProperty("decompile_status", funcStatus);
                        row.addProperty("resumed_from_checkpoint", true);
                        row.addProperty("file", outRelFile);
                        rows.add(row);
                    } else {
                        attempted++;
                        JsonObject row = new JsonObject();
                        row.addProperty("address", address);
                        row.addProperty("rva", rvaHex);
                        row.addProperty("size", bodySize);
                        row.addProperty("name", fn.getName());
                        row.addProperty("category", fnCat);
                        row.addProperty("group", fnGroup);
                        JsonObject seedInfo = seedFunctions.get(fn);
                        if (seedInfo != null) row.add("seed", seedInfo);
                        row.add("matched_api_candidates", new Gson().toJsonTree(
                            apiLabels.getOrDefault(fn, Collections.emptySet())));

                        DecompileResults result = decompiler.decompileFunction(fn, timeout, monitor);
                        if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                            String errMsg = result.getErrorMessage() != null ? result.getErrorMessage() : "decompilation_failed";
                            boolean isTimeout = result.isTimedOut() || errMsg.toLowerCase().contains("timeout");
                            funcStatus = isTimeout ? "TIMEOUT" : "FAILED";
                            statusReason = errMsg;
                            if (isTimeout) timedOut++;
                            failed++;

                            row.addProperty("status", "unavailable");
                            row.addProperty("decompile_status", funcStatus);
                            row.addProperty("reason", errMsg);
                            try {
                                Path raw = root.resolve("fallback_" + address + ".pcode.json");
                                String rva = Long.toUnsignedString(rvaLong, 16);
                                runScript("WinArchRawPcode.java", new String[] {rva, "65536", "16384", raw.toString()});
                                row.addProperty("raw_pcode", raw.toString());
                                row.addProperty("assembly", raw.toString() + ".asm");
                                row.addProperty("fallback_status", "raw_ir_available_high_decompiler_failed");
                            } catch (Exception rawError) { row.addProperty("fallback_error", rawError.toString()); }

                            JsonObject failEntry = new JsonObject();
                            failEntry.addProperty("address", address);
                            failEntry.addProperty("rva", rvaHex);
                            failEntry.addProperty("name", fn.getName());
                            failEntry.addProperty("status", funcStatus);
                            failEntry.addProperty("reason", errMsg);
                            failureRows.add(failEntry);
                        } else {
                            funcStatus = fn.isThunk() ? "THUNK" : "DECOMPILED";
                            String safe = fn.getName().replaceAll("[^A-Za-z0-9_.-]", "_");
                            if (safe.length() > 100) safe = safe.substring(0, 100);
                            String folder = fnGroup;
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
                            Files.writeString(out, "/* Ghidra approximation (LEVEL B pseudocode); not original source.\n" +
                                "Address: " + address + " (RVA " + rvaHex + "); category: " + fnCat + ".\n" +
                                "Decompiler warnings and undefined types are retained. */\n\n" +
                                result.getDecompiledFunction().getC(), StandardCharsets.UTF_8);
                            outRelFile = root.relativize(out).toString().replace('\\', '/');
                            row.addProperty("status", "exported");
                            row.addProperty("decompile_status", funcStatus);
                            row.addProperty("file", outRelFile);
                            header.append("/* ").append(address).append(" (").append(rvaHex).append(") */\n")
                                .append(result.getDecompiledFunction().getSignature()).append(";\n");
                            emitted++;
                        }
                        JsonObject cpEntry = new JsonObject();
                        cpEntry.addProperty("address", address);
                        cpEntry.addProperty("rva", rvaHex);
                        cpEntry.addProperty("name", fn.getName());
                        cpEntry.addProperty("status", funcStatus);
                        if (outRelFile != null) cpEntry.addProperty("file", outRelFile);
                        if (statusReason != null) cpEntry.addProperty("reason", statusReason);
                        cpWriter.write(cpEntry.toString());
                        cpWriter.newLine();
                        cpWriter.flush();
                        rows.add(row);
                    }
                }

                inv.addProperty("decompile_status", funcStatus);
                if (statusReason != null) inv.addProperty("status_reason", statusReason);
                if (outRelFile != null) inv.addProperty("file", outRelFile);
                fullInventory.add(inv);

                JsonObject sm = new JsonObject();
                sm.addProperty("address", address);
                sm.addProperty("rva", rvaHex);
                sm.addProperty("name", fn.getName());
                sm.addProperty("category", fnCat);
                sm.addProperty("status", funcStatus);
                if (statusReason != null) sm.addProperty("reason", statusReason);
                if (outRelFile != null) sm.addProperty("file", outRelFile);
                statusMatrix.add(sm);
            }
        } finally { decompiler.dispose(); }

        JsonObject coverage = new JsonObject();
        coverage.addProperty("mode", unlimited ? "full" : "targeted_or_bounded");
        coverage.addProperty("total_discovered", totalDiscovered);
        coverage.addProperty("external_functions", external);
        coverage.addProperty("thunk_functions", thunks);
        coverage.addProperty("total_eligible", eligible);
        coverage.addProperty("total_attempted", attempted);
        coverage.addProperty("total_decompiled", emitted);
        coverage.addProperty("total_resumed_from_checkpoint", resumed);
        coverage.addProperty("total_failed", failed);
        coverage.addProperty("total_timeout", timedOut);
        coverage.addProperty("total_skipped_by_policy", skippedPolicy);
        coverage.addProperty("total_not_attempted", Math.max(0, eligible - attempted));
        coverage.addProperty("inventory_coverage", totalDiscovered > 0 ? (double) fullInventory.size() / totalDiscovered : 0.0);
        coverage.addProperty("decompilation_coverage_of_eligible", eligible > 0 ? (double) emitted / eligible : 0.0);
        coverage.addProperty("decompilation_coverage_of_attempted", attempted > 0 ? (double) emitted / attempted : 0.0);
        coverage.addProperty("stop_reason", stop);

        JsonObject report = new JsonObject();
        report.addProperty("ok", true);
        report.addProperty("module", currentProgram.getName());
        report.addProperty("image_base", imageBase.toString());
        report.addProperty("total_discovered", totalDiscovered);
        report.addProperty("inventory_eligible", eligible);
        report.addProperty("external_skipped", external);
        report.addProperty("attempted", attempted);
        report.addProperty("emitted", emitted);
        report.addProperty("failed", failed);
        report.addProperty("timed_out", timedOut);
        report.addProperty("unattempted", Math.max(0, eligible - attempted));
        report.addProperty("stop_reason", stop);
        report.add("coverage", coverage);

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
            unlimited ? "full_uncapped_inventory_prioritized" :
            prioritize ? "direct_api_groups_then_export_then_other" : "prioritized_bounded_or_explicit");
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

        // Write full uncapped inventory & RC.03 decompilation artifacts
        JsonObject invDoc = new JsonObject();
        invDoc.addProperty("module", currentProgram.getName());
        invDoc.addProperty("image_base", imageBase.toString());
        invDoc.addProperty("total_discovered", totalDiscovered);
        invDoc.addProperty("truncated", false);
        invDoc.add("functions", fullInventory);

        Files.writeString(runParent.resolve("FULL_FUNCTION_INVENTORY.json"), gson.toJson(invDoc), StandardCharsets.UTF_8);
        Files.writeString(runParent.resolve("FUNCTION_STATUS_MATRIX.json"), gson.toJson(statusMatrix), StandardCharsets.UTF_8);
        Files.writeString(runParent.resolve("DECOMPILATION_COVERAGE.json"), gson.toJson(coverage), StandardCharsets.UTF_8);
        Files.writeString(runParent.resolve("DECOMPILATION_FAILURES.json"), gson.toJson(failureRows), StandardCharsets.UTF_8);

        Files.writeString(root.resolve("index.json"), gson.toJson(report), StandardCharsets.UTF_8);
        Files.writeString(root.resolve("functions.h"), header.toString(), StandardCharsets.UTF_8);
        Files.writeString(Paths.get(args[3]), gson.toJson(report), StandardCharsets.UTF_8);
    }
}
