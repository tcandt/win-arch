"""Android APK/DEX analysis adapters powered by JADX and Apktool."""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..config import AppConfig
from ..workspace import WorkspaceManager, file_sha256
from .common import failure, missing_tool, run_command, target_file


def _java_env(config: AppConfig) -> tuple[Path | None, dict[str, str]]:
    for key in ("jdk21", "ghidra_java"):
        java_exe = config.tool_path(key)
        if java_exe.is_file():
            java_home = java_exe.parent.parent
            env = {
                "JAVA_HOME": str(java_home),
                "PATH": f"{java_exe.parent}{os.pathsep}{os.environ.get('PATH', '')}",
            }
            return java_exe, env
    return None, {}


def _parse_android_manifest(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {}
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
        ns = "{http://schemas.android.com/apk/res/android}"
        permissions = [
            el.attrib.get(f"{ns}name", "")
            for el in root.findall("uses-permission")
            if el.attrib.get(f"{ns}name")
        ]
        app = root.find("application")
        components: dict[str, list[dict[str, Any]]] = {
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
        }
        if app is not None:
            mapping = {
                "activity": "activities",
                "service": "services",
                "receiver": "receivers",
                "provider": "providers",
            }
            for tag, bucket in mapping.items():
                for el in app.findall(tag):
                    components[bucket].append({
                        "name": el.attrib.get(f"{ns}name", ""),
                        "exported": el.attrib.get(f"{ns}exported"),
                        "has_intent_filter": el.find("intent-filter") is not None,
                    })
        return {
            "package": root.attrib.get("package", ""),
            "version_name": root.attrib.get(f"{ns}versionName", ""),
            "version_code": root.attrib.get(f"{ns}versionCode", ""),
            "permissions": permissions,
            "components": components,
        }
    except ET.ParseError:
        text = manifest_path.read_text(encoding="utf-8", errors="replace")
        pkg = re.search(r'package="([^"]+)"', text)
        return {"package": pkg.group(1) if pkg else "", "raw_preview": text[:2048]}


def decompile_apk_jadx(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    deobfuscate: bool = False,
    max_files: int = 200,
) -> dict[str, Any]:
    """Decompile an Android APK, DEX, AAR, or JAR into readable Java source via JADX."""
    if not 1 <= max_files <= 5000:
        return failure("invalid_argument", "max_files must be between 1 and 5000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    jadx_bin = config.tool_path("jadx")
    if not jadx_bin.is_file():
        return missing_tool(jadx_bin)

    _, env = _java_env(config)
    run_dir = workspace.new_run(path, "jadx")
    out_dir = run_dir / "decompiled"
    cmd = [str(jadx_bin), "-d", str(out_dir)]
    if deobfuscate:
        cmd.append("--deobf")
    cmd.append(str(path))

    proc = run_command(cmd, timeout=config.headless_timeout, logs_dir=run_dir, env=env or None)
    sources_dir = out_dir / "sources"
    java_files = sorted(
        str(p.relative_to(out_dir)) for p in sources_dir.rglob("*.java")
    ) if sources_dir.is_dir() else []
    manifest = _parse_android_manifest(out_dir / "resources" / "AndroidManifest.xml")

    return {
        "ok": bool(proc.get("ok") or java_files),
        "available": True,
        "engine": "jadx",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "output_dir": str(out_dir),
        "returncode": proc.get("returncode"),
        "manifest": manifest,
        "java_file_count": len(java_files),
        "java_files_truncated": len(java_files) > max_files,
        "java_files": java_files[:max_files],
        "stderr": proc.get("stderr", "")[:4096],
    }


def unpack_apk_resources(
    target: str | Path,
    config: AppConfig,
    workspace: WorkspaceManager,
    *,
    no_src: bool = False,
    max_files: int = 200,
) -> dict[str, Any]:
    """Decode Android APK resources, AndroidManifest.xml, native libs, and smali via Apktool."""
    if not 1 <= max_files <= 5000:
        return failure("invalid_argument", "max_files must be between 1 and 5000.")
    try:
        path = target_file(target)
    except (OSError, ValueError) as exc:
        return failure("invalid_target", str(exc), target=str(target))

    apktool_jar = config.tool_path("apktool")
    if not apktool_jar.is_file():
        return missing_tool(apktool_jar)

    java_exe, env = _java_env(config)
    java_cmd = str(java_exe) if java_exe else "java"

    run_dir = workspace.new_run(path, "apktool")
    out_dir = run_dir / "unpacked"
    cmd = [java_cmd, "-jar", str(apktool_jar), "d", "-f", "-o", str(out_dir)]
    if no_src:
        cmd.append("-s")
    cmd.append(str(path))

    proc = run_command(cmd, timeout=config.headless_timeout, logs_dir=run_dir, env=env or None)
    if not proc.get("ok") and not out_dir.is_dir():
        return {**proc, "engine": "apktool", "target": str(path), "run_dir": str(run_dir)}

    manifest = _parse_android_manifest(out_dir / "AndroidManifest.xml")
    native_libs = sorted(
        str(p.relative_to(out_dir)) for p in (out_dir / "lib").rglob("*.so")
    ) if (out_dir / "lib").is_dir() else []
    smali_count = sum(1 for _ in out_dir.rglob("*.smali")) if out_dir.is_dir() else 0
    res_files = sorted(
        str(p.relative_to(out_dir)) for p in (out_dir / "res").rglob("*") if p.is_file()
    ) if (out_dir / "res").is_dir() else []

    return {
        "ok": bool(proc.get("ok")),
        "available": True,
        "engine": "apktool",
        "target": str(path),
        "sha256": file_sha256(path),
        "run_dir": str(run_dir),
        "output_dir": str(out_dir),
        "manifest": manifest,
        "native_libs": native_libs,
        "smali_file_count": smali_count,
        "resource_file_count": len(res_files),
        "resource_files_truncated": len(res_files) > max_files,
        "resource_files": res_files[:max_files],
    }
