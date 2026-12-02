"""RELEASE.05: Generate ENGINE_MANIFEST.json and package WinArch-3.1.0-Windows-x64-Portable.zip."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from winarch_mcp.__about__ import __version__


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_engine_manifest() -> dict:
    lock = json.loads((ROOT / "engines.lock.json").read_text(encoding="utf-8"))
    lock_by_id = {e["engine_id"]: e for e in lock.get("engines", [])}

    bundled = [
        {
            "id": "winarch-mcp",
            "package_type": "bundled_in_main_exe",
            "version": __version__,
            "license": "MIT",
            "redistributed_in_zip": True,
            "executable_relpath": "winarch-mcp.exe",
            "offline_available": True,
            "internet_required": False,
            "note": "Bundles Python 3.14 runtime, FastMCP, Capstone, LIEF, YARA-X, pefile, Z3, Frida Python bindings, SQLite Evidence DB, PE32/PE64 RTTI & Class Graph analyzer.",
        },
        {
            "id": "winarch-emulator",
            "package_type": "bundled_worker_exe",
            "version": __version__,
            "license": "MIT + GPL-2.0 (Unicorn)",
            "redistributed_in_zip": True,
            "executable_relpath": "tools/winarch-emulator.exe",
            "offline_available": True,
            "internet_required": False,
            "note": "Isolated non-CFG Unicorn CPU emulation worker invoked by wa_emulate_slice.",
        },
    ]

    ext_meta = {
        "ghidra": ("core_required_deep", "tools/jdk25/bin/java.exe (pinned JDK 25)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "jdk25": ("core_required_deep", "None (portable JDK archive)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "rizin": ("core_required", "None (static portable zip)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "capa": ("core_required", "None (standalone binary)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "floss": ("core_required", "None (standalone binary)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "diec": ("core_required", "None (installed via install_analysis_tools.ps1)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_analysis_tools.ps1 -Phase Core"),
        "ilspycmd": ("extended_dotnet", ".NET runtime / dotnet tool", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_analysis_tools.ps1 -Phase Core"),
        "jadx": ("extended_android", "Portable Java", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "apktool": ("extended_android", "Portable Java", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "jdk21": ("extended_java", "None", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "pe_sieve32": ("extended_dynamic", "None (standalone binary)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "pe_sieve64": ("extended_dynamic", "None (standalone binary)", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "x64dbg": ("extended_optional_debugger", "GUI / x64dbg-MCP-Server plugin", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "x64dbg_mcp": ("extended_optional_debugger", "x64dbg", "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile"),
        "retdec": ("optional_unavailable_decompiler", "External OpenSSL 1.1 libcrypto-1_1-x64.dll (EOL; not redistributed)", "Optional only; omitted from mandatory Windows Core"),
    }

    external = []
    for eid, (role, prereqs, cmd) in ext_meta.items():
        lk = lock_by_id.get(eid, {})
        external.append({
            "id": eid,
            "role": role,
            "package_type": "external_portable_provider",
            "version": lk.get("release_tag", "pinned_in_installer"),
            "license": lk.get("license", "See THIRD_PARTY_NOTICES.md"),
            "upstream_repository": lk.get("upstream_repository"),
            "redistributed_in_zip": False,
            "expected_install_path": lk.get("executable_relpath", f"tools/{eid}"),
            "prerequisites": prereqs,
            "install_command": cmd,
            "offline_available": False,
            "internet_required": True,
            "provenance_status": lk.get("provenance_status", "INSTALLER_PINNED"),
        })

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "winarch_version": __version__,
        "package_profile": "WinArch_Windows_Core_Slim_Zip_Plus_Pinned_External_Installers",
        "standalone_claim_disclaimer": (
            "The core ZIP bundles winarch-mcp.exe and tools/winarch-emulator.exe (running bundled inspection, "
            "disassembly, YARA-X, RTTI, PE resources, SQLite Evidence DB, and Unicorn emulation offline), "
            "while external CLI engines (Ghidra, JDK25, Rizin, DIE, capa, FLOSS, ILSpy, JADX, Apktool, pe-sieve, x64dbg) "
            "are NOT redistributed inside the ZIP and require scripts/install_all_engines.ps1 (internet) or pre-populated tools/ offline."
        ),
        "bundled_components": bundled,
        "external_providers": external,
    }


def main() -> None:
    manifest = build_engine_manifest()
    (ROOT / "ENGINE_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    dist_dir = ROOT / "dist-v3.1"
    pkg_name = "WinArch-3.1.0-Windows-x64-Portable"
    pkg_dir = dist_dir / pkg_name
    zip_path = dist_dir / f"{pkg_name}.zip"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True, exist_ok=True)

    # Copy ONLY Win-Arch artifacts + redistributable workers/configs/scripts (no third-party redistribution)
    shutil.copy2(dist_dir / "winarch-mcp.exe", pkg_dir / "winarch-mcp.exe")
    (pkg_dir / "tools").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "tools" / "winarch-emulator.exe", pkg_dir / "tools" / "winarch-emulator.exe")
    shutil.copy2(ROOT / "tools" / "pyinstxtractor.py", pkg_dir / "tools" / "pyinstxtractor.py")
    if (ROOT / "tools" / "frida_scripts").is_dir():
        shutil.copytree(ROOT / "tools" / "frida_scripts", pkg_dir / "tools" / "frida_scripts")

    for fname in ("config.yaml", "engines.lock.json", "requirements.lock", "ENGINE_MANIFEST.json",
                  "README.md", "QUICKSTART.md", "THIRD_PARTY_NOTICES.md", "LICENSE"):
        shutil.copy2(ROOT / fname, pkg_dir / fname)

    shutil.copytree(ROOT / "skills", pkg_dir / "skills")
    shutil.copytree(ROOT / "rules", pkg_dir / "rules")
    (pkg_dir / "scripts").mkdir(parents=True, exist_ok=True)
    for sname in ("install_all_engines.ps1", "install_analysis_tools.ps1"):
        shutil.copy2(ROOT / "scripts" / sname, pkg_dir / "scripts" / sname)

    # Generate SHA256SUMS.txt for the portable package directory
    sum_lines = []
    files_meta = []
    for f in sorted(p for p in pkg_dir.rglob("*") if p.is_file()):
        rel = str(f.relative_to(pkg_dir)).replace("\\", "/")
        h = sha256_file(f)
        sum_lines.append(f"{h}  {rel}")
        files_meta.append({"path": rel, "size_bytes": f.stat().st_size, "sha256": h})
    (pkg_dir / "SHA256SUMS.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    # Build deterministic-compression ZIP containing top-level WinArch-3.1.0-Windows-x64-Portable/
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in sorted(p for p in pkg_dir.rglob("*") if p.is_file()):
            arc = f"{pkg_name}/{f.relative_to(pkg_dir).as_posix()}"
            zf.write(f, arcname=arc)

    out_dir = ROOT / "artifacts" / "v3.1" / "release-acceptance"
    out_dir.mkdir(parents=True, exist_ok=True)
    pkg_manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "package_name": pkg_name,
        "zip_path": str(zip_path),
        "zip_size_bytes": zip_path.stat().st_size,
        "zip_sha256": sha256_file(zip_path),
        "package_type": "core_executable_plus_pinned_external_installers",
        "fully_standalone_without_external_tools": False,
        "standalone_bundled_capabilities": [
            "wa_get_server_info", "wa_engine_registry", "wa_inspect_pe (pefile)", "wa_inspect_binary (LIEF)",
            "wa_yara_scan (YARA-X)", "wa_extract_resources (pefile)", "wa_disassemble (Capstone)",
            "wa_analyze_cpp_classes (PE32/PE64 RTTI)", "wa_emulate_slice (Unicorn worker)", "wa_query_evidence (SQLite)",
        ],
        "external_engines_install_command": "powershell -ExecutionPolicy Bypass -File .\\scripts\\install_all_engines.ps1 -Suite All -UseLockfile",
        "files_count": len(files_meta) + 1,
        "files": files_meta,
    }
    (out_dir / "PORTABLE_DISTRIBUTION_MANIFEST.json").write_text(json.dumps(pkg_manifest, indent=2), encoding="utf-8")
    print(json.dumps({
        "zip": str(zip_path),
        "size_mb": round(zip_path.stat().st_size / (1024 * 1024), 2),
        "sha256": pkg_manifest["zip_sha256"],
        "file_count": pkg_manifest["files_count"],
    }, indent=2))


if __name__ == "__main__":
    main()
