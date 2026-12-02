"""Review existing MFC evidence and optionally export selected methods via frozen MCP."""
import argparse
import asyncio
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "workspace/360Auto-full-src"
VALIDATION = OUT / "validation/mfc"
CUSTOM_UI = ("CVIEButton", "CVIEChildDlg", "CVIEDialog", "CVIELabel",
             "CVIETextBox", "CStyleButton", "CStyleDialog")


def load(path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def protected_hashes():
    paths = [p for p in (ROOT/"src").rglob("*") if p.is_file() and p.suffix in (".py", ".java")]
    paths += [ROOT/"build_exe.bat", ROOT/"dist/winarch-mcp.exe", OUT/"360Auto_iat_rebuilt.dll"]
    paths += [ROOT/"targets/360Auto"/name for name in ("360Auto.exe", "360Auto.dll", "360AutoExt.dll")]
    return {str(p.relative_to(ROOT)): digest(p) for p in paths}


def prepare():
    VALIDATION.mkdir(parents=True, exist_ok=True)
    ui, rtti = load(OUT/"mfc_ui_map.json"), load(OUT/"rtti_classes.json")
    strings, original_seeds = load(OUT/"strings_catalog.json"), load(OUT/"business_seeds.json")
    assert len({ui["sha256"], rtti["sha256"], strings["sha256"], original_seeds["sha256"],
                digest(OUT/"360Auto_iat_rebuilt.dll")}) == 1
    unclassified = [c for c in rtti["classes"] if c["classification"] == "unclassified"]
    assert len(unclassified) == 58
    save(OUT/"mfc_rtti_58.json", dict(sha256=ui["sha256"], count=58, classes=unclassified))
    lines = ["# Toàn bộ 58 RTTI type chưa phân loại",
             "", "Địa chỉ và CHD lấy nguyên từ `rtti_classes.json`. `—` nghĩa là chưa tìm thấy.",
             "Tên MFC/COM hoặc kế thừa CWnd không tự chứng minh ownership của sản phẩm.", "",
             "| # | Type đã demangle | vftable VA | Slot `.text` | Base descriptors CHD |",
             "| ---: | --- | --- | ---: | --- |"]
    for n, c in enumerate(unclassified, 1):
        tables = "; ".join(v["va"] for v in c["vftables"]) or "—"
        bases = "; ".join(" → ".join(b["name"] for b in l["base_descriptors"][1:])
                          for l in c["locators"]) or "—"
        count = sum(len(v["methods"]) for v in c["vftables"])
        lines.append(f"| {n} | {c['name']} | {tables} | {count} | {bases} |")
    (OUT/"MFC_RTTI_58.md").write_text("\n".join(lines)+"\n", encoding="utf8")
    by_id = {s["id"]: s for s in strings["strings"]}
    review = []
    for seed in original_seeds["manual_review"]["excluded"]:
        values = [by_id[e["string_id"]]["value"] for e in seed["evidence"]
                  if e["kind"] == "string_xref_function_candidate"]
        text = " ".join(values)
        if "ATLMFC" in text:
            group = "mfc_framework_source_path"
        elif re.search(r"CorExitProcess|AppPolicyGetProcessTerminationMethod", text):
            group = "crt_process_termination"
        elif re.search(r"tooltips_class32|^Execute$|Caption Bar|Other Tasks Pane|^Button$", text):
            group = "generic_framework_ui_labels"
        elif re.search(r"\.dll\b", text, re.I) and "Common Files" not in text:
            group = "system_or_mfc_library_wrapper"
        else:
            group = "ssl_crypto_or_nonspecific_text"
        review.append(dict(address=seed["address"], strings=values, group=group,
                           product_feature_established=False,
                           reconsidered_for_ui_context=group == "generic_framework_ui_labels",
                           reason="No product-specific screen/account/configuration/endpoint semantics "
                                  "or binding to the newly discovered custom UI classes is established."))
    assert len(review) == 59
    save(OUT/"mfc_rejected_seed_review.json", dict(
        sha256=ui["sha256"], count=59, group_counts=dict(Counter(r["group"] for r in review)),
        candidates=review, restored_as_product_business_seeds=0))
    custom = {c["name"]: c for c in ui["runtime"]["classes"] if c["name"] in CUSTOM_UI}
    seeds = {}
    def offer(name, address, role, evidence):
        row = seeds.setdefault(address, dict(address=address, address_kind="va",
                     name=name+"__"+role, class_name=name, subsystem="custom_ui_candidate",
                     create_function=True, evidence=[]))
        row["evidence"].append(evidence)
    for name in ("CVIEChildDlg", "CVIEDialog", "CStyleDialog"):
        table = custom[name]["vftable_candidate"]
        wanted = (20, 24, 67, 69, 94) if name == "CVIEDialog" else (
            (20, 24, 67, 94) if name == "CStyleDialog" else (20, 67, 94))
        for method in table["methods"]:
            if method["index"] in wanted and method["differs_from_parent"]:
                offer(name, method["va"], "virtual_slot_"+str(method["index"]),
                      dict(kind="different_from_mfc_parent_slot", vftable=table["va"], **method))
    for name in ("CVIEButton", "CStyleButton", "CVIELabel"):
        table = custom[name]["vftable_candidate"]
        method = next(m for m in table["methods"] if m["index"] == 90)
        offer(name, method["va"], "virtual_slot_90",
              dict(kind="custom_or_overridden_virtual_slot", vftable=table["va"], **method))
    event_priorities = {
        "CVIEButton": ["WM_MOUSEMOVE", "WM_MOUSEHOVER", "WM_MOUSELEAVE"],
        "CVIEChildDlg": ["WM_SIZE", "WM_CTLCOLOR"],
        "CVIEDialog": ["WM_NCHITTEST", "WM_NCLBUTTONDOWN", "WM_SETTEXT"],
        "CVIELabel": ["WM_LBUTTONUP", "WM_SETTEXT"],
        "CVIETextBox": ["WM_SETFOCUS", "WM_KILLFOCUS", "WM_SETTEXT", "WM_TIMER"],
        "CStyleDialog": ["WM_PAINT", "WM_NCHITTEST"],
    }
    for name, events in event_priorities.items():
        mapping = custom[name]["message_map_candidate"]
        for event in events:
            for entry in mapping["entries"]:
                if entry["message_name"] == event:
                    offer(name, entry["handler_va"], event,
                          dict(kind="afx_message_map_entry", map_va=mapping["va"],
                               getter_va=mapping["getter_va"], **entry))
    selected = list(seeds.values())[:30]
    save(OUT/"mfc_business_seeds.json", dict(
        target=ui["target"], sha256=ui["sha256"], selected_count=len(selected), seeds=selected,
        selection_authority="static_custom_ui_candidate_not_confirmed_product_business",
        excluded="MFC inherited methods, GetRuntimeClass/get-map accessors and deleting destructors",
        limitations=["Virtual slots are not renamed OnInitDialog/DoDataExchange without symbol proof.",
                     "No RT_DIALOG/RT_MENU/RT_STRING feature labels exist in this selected PE."]))
    print(json.dumps(dict(unclassified=58, rejected_review=len(review),
                          review_groups=dict(Counter(r["group"] for r in review)),
                          custom_runtime_classes=len(custom), selected=len(selected))))
    return selected


async def export(seeds, seconds):
    transport = StdioTransport(command=str(ROOT/"dist/winarch-mcp.exe"),
                              args=["--config", str(ROOT/"config.yaml"), "serve"])
    async with Client(transport, timeout=650) as client:
        tools = await client.list_tools()
        schema = next(t.input_schema for t in tools if t.name == "wa_ghidra_export_c")
        catalog = dict(tool_count=len(tools), server_info=(await client.call_tool("wa_get_server_info")).data,
                       export_schema=schema, frozen_executable_sha256=digest(ROOT/"dist/winarch-mcp.exe"))
        save(VALIDATION/"catalog.json", catalog)
        required = {"allowed_sections", "skip_high_entropy_sections", "seed_addresses"}
        assert required.issubset(schema["properties"])
        print(json.dumps(dict(fresh_stdio_tools=len(tools), required_parameters_present=True)), flush=True)
        result = (await client.call_tool("wa_ghidra_export_c", dict(
            target=str(OUT/"360Auto_iat_rebuilt.dll"), max_functions=30, timeout_seconds=5,
            output_dir="360Auto-full-src/mfc_ui_decompiled",
            allowed_sections=[".text", ".rdata", ".data"], skip_high_entropy_sections=True,
            seed_addresses=seeds, analysis_timeout_seconds=seconds))).data
        save(VALIDATION/"export.json", result)
        print(json.dumps({k: result.get(k) for k in
                          ("ok", "error", "index", "auto_analysis_completed", "explicit_seed_count")}), flush=True)
        if not result.get("ok"):
            raise RuntimeError("Export failed; read retained result/logs.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--analysis-seconds", type=int, default=3)
    args = parser.parse_args()
    before = protected_hashes()
    try:
        seeds = prepare()
        if args.export:
            asyncio.run(export(seeds, args.analysis_seconds))
    finally:
        after = protected_hashes()
        save(VALIDATION/"source-integrity.json", dict(before=before, after=after, unchanged=before == after))
        if before != after:
            raise RuntimeError("Protected source/binary/input changed.")


if __name__ == "__main__":
    main()
