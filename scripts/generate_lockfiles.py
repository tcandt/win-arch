"""Generate reproducible engines.lock.json and requirements.lock from verified local artifacts."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_release_asset(record_path: Path, pattern_substr: str) -> dict[str, Any] | None:
    if not record_path.is_file():
        return None
    data = json.loads(record_path.read_text(encoding="utf-8-sig"))
    for asset in data.get("assets", []):
        if pattern_substr in asset.get("name", ""):
            digest = asset.get("digest") or ""
            pub_sha = digest[7:].lower() if digest.startswith("sha256:") else None
            return {
                "release_tag": data.get("tag_name"),
                "asset_filename": asset.get("name"),
                "download_url": asset.get("browser_download_url"),
                "size_bytes": asset.get("size"),
                "published_sha256": pub_sha,
            }
    return None


def main() -> None:
    rec30 = ROOT / "workspace" / "tool-install-3.0.0"
    rec20 = ROOT / "workspace" / "tool-install-2.0.0"
    rec10 = ROOT / "workspace" / "tool-install-2026-11-30"
    dl = ROOT / "tools" / ".downloads"

    specs = [
        ("capa", "mandiant/capa", rec30 / "mandiant-capa.release.json", "windows.zip", "tools/capa", "tools/capa/capa.exe", ["--version"], "Apache-2.0"),
        ("floss", "mandiant/flare-floss", rec30 / "mandiant-flare-floss.release.json", "windows.zip", "tools/floss", "tools/floss/floss.exe", ["--version"], "Apache-2.0"),
        ("rizin", "rizinorg/rizin", rec30 / "rizinorg-rizin.release.json", "windows-static", "tools/rizin", "tools/rizin/bin/rizin.exe", ["-v"], "LGPL-3.0"),
        ("retdec", "avast/retdec", rec30 / "avast-retdec.release.json", "Windows-Release.7z", "tools/retdec", "tools/retdec/bin/retdec-decompiler.exe", ["--help"], "MIT"),
        ("jadx", "skylot/jadx", rec30 / "skylot-jadx.release.json", "jadx-", "tools/jadx", "tools/jadx/bin/jadx.bat", ["--version"], "Apache-2.0"),
        ("apktool", "iBotPeaches/Apktool", rec30 / "iBotPeaches-Apktool.release.json", ".jar", "tools/apktool", "tools/apktool/apktool.jar", ["--version"], "Apache-2.0"),
        ("ghidra", "NationalSecurityAgency/ghidra", rec10 / "NationalSecurityAgency-ghidra-release.json", "_PUBLIC_", "tools/ghidra", "tools/ghidra/support/analyzeHeadless.bat", [], "Apache-2.0"),
        ("jdk21", "adoptium/temurin21-binaries", rec10 / "adoptium-temurin21-binaries-release.json", "OpenJDK21U-jdk_x64_windows_hotspot", "tools/jdk", "tools/jdk/bin/java.exe", ["-version"], "GPL-2.0-with-classpath-exception"),
        ("jdk25", "adoptium/temurin25-binaries", rec10 / "adoptium-temurin25-binaries-release.json", "OpenJDK25U-jdk_x64_windows_hotspot", "tools/jdk25", "tools/jdk25/bin/java.exe", ["-version"], "GPL-2.0-with-classpath-exception"),
        ("x64dbg", "x64dbg/x64dbg", rec10 / "x64dbg-x64dbg-release.json", "snapshot_", "tools/x64dbg", "tools/x64dbg/release/x64/x64dbg.exe", [], "GPL-3.0"),
        ("x64dbg_mcp", "duty1g/x64dbg-mcp-server", rec10 / "duty1g-x64dbg-mcp-server-release.json", "x64dbg-MCP-Server", "tools/x64dbg-mcp-server", "tools/x64dbg/release/x64/plugins/x64dbg-MCP-Server.dp64", [], "MIT"),
        ("pe_sieve64", "hasherezade/pe-sieve", rec20 / "hasherezade-pe-sieve.release.json", "pe-sieve64.exe", "tools/pe-sieve", "tools/pe-sieve/pe-sieve64.exe", ["/version"], "BSD-2-Clause"),
        ("pe_sieve32", "hasherezade/pe-sieve", rec20 / "hasherezade-pe-sieve.release.json", "pe-sieve32.exe", "tools/pe-sieve", "tools/pe-sieve/pe-sieve32.exe", ["/version"], "BSD-2-Clause"),
    ]

    entries: list[dict[str, Any]] = []
    for eid, repo, rec_file, substr, install_dir, exe_rel, probe, lic in specs:
        asset_info = load_release_asset(rec_file, substr) or {}
        archive_path = (dl / asset_info["asset_filename"]) if asset_info.get("asset_filename") else None
        local_archive_sha = sha256_file(archive_path) if (archive_path and archive_path.is_file()) else None
        exe_path = ROOT / exe_rel
        exe_sha = sha256_file(exe_path) if exe_path.is_file() else None
        pub_sha = asset_info.get("published_sha256")
        if pub_sha and local_archive_sha and pub_sha == local_archive_sha:
            provenance = "UPSTREAM_DIGEST_VERIFIED"
        elif pub_sha:
            provenance = "UPSTREAM_DIGEST_PUBLISHED"
        elif local_archive_sha or exe_sha:
            provenance = "CHECKSUM_LOCALLY_RECORDED"
        else:
            provenance = "PROVENANCE_UNAVAILABLE"

        entries.append({
            "engine_id": eid,
            "upstream_repository": f"https://github.com/{repo}",
            "release_tag": asset_info.get("release_tag"),
            "asset_filename": asset_info.get("asset_filename"),
            "download_url": asset_info.get("download_url"),
            "published_sha256": pub_sha,
            "verified_archive_sha256": local_archive_sha,
            "installed_binary_sha256": exe_sha,
            "provenance_status": provenance,
            "platform": "windows",
            "architecture": "x86_64" if eid != "pe_sieve32" else "x86",
            "license": lic,
            "install_dir": install_dir,
            "executable_relpath": exe_rel,
            "version_probe_args": probe,
        })

    lock = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "winarch_version": "3.1.0",
        "engines": entries,
    }
    (ROOT / "engines.lock.json").write_text(json.dumps(lock, indent=2), encoding="utf-8")

    # Generate requirements.lock from active venv (excluding editable local winarch_mcp line)
    proc = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, check=True)
    req_lines = [
        line for line in proc.stdout.splitlines()
        if line.strip() and not line.startswith("-e ") and not line.lower().startswith("winarch_mcp")
    ]
    (ROOT / "requirements.lock").write_text("\n".join(sorted(req_lines)) + "\n", encoding="utf-8")
    print(f"Generated engines.lock.json ({len(entries)} engines) and requirements.lock ({len(req_lines)} pinned packages).")


if __name__ == "__main__":
    main()
