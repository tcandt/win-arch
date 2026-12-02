"""Build an owned signed Android APK fixture using the locally installed Android SDK + JDK."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "benchmarks" / "src" / "android_bench"
OUT_APK = ROOT / "benchmarks" / "bin" / "OwnedWinArchBench.apk"


def main() -> None:
    sdk = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
    build_tools = sorted((sdk / "build-tools").iterdir())[-1]
    platform_dir = sorted((sdk / "platforms").iterdir())[-1]
    android_jar = platform_dir / "android.jar"

    jdk_bin = ROOT / "tools" / "jdk" / "bin"
    if not (jdk_bin / "javac.exe").is_file():
        jdk_bin = ROOT / "tools" / "jdk25" / "bin"

    javac = jdk_bin / "javac.exe"
    keytool = jdk_bin / "keytool.exe"
    aapt2 = build_tools / "aapt2.exe"
    d8 = build_tools / "d8.bat"
    zipalign = build_tools / "zipalign.exe"
    apksigner = build_tools / "apksigner.bat"

    for req in (android_jar, javac, keytool, aapt2, d8, zipalign, apksigner):
        if not req.is_file():
            raise SystemExit(f"Missing required Android build component: {req}")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        res_zip = tmp / "res.zip"
        classes_dir = tmp / "classes"
        dex_dir = tmp / "dex"
        classes_dir.mkdir()
        dex_dir.mkdir()

        # 1. Compile resources with aapt2
        subprocess.run([str(aapt2), "compile", "--dir", str(SRC / "res"), "-o", str(res_zip)], check=True)

        # 2. Link base unsigned APK
        unaligned = tmp / "base.apk"
        subprocess.run([
            str(aapt2), "link",
            "-o", str(unaligned),
            "-I", str(android_jar),
            "--manifest", str(SRC / "AndroidManifest.xml"),
            str(res_zip),
        ], check=True)

        # 3. Compile Java sources (--release 8 for universal dex compatibility)
        java_files = [str(p) for p in (SRC / "src").rglob("*.java")]
        subprocess.run([
            str(javac), "--release", "8",
            "-cp", str(android_jar),
            "-d", str(classes_dir),
            *java_files,
        ], check=True)

        # 4. Dex with d8
        class_files = [str(p) for p in classes_dir.rglob("*.class")]
        subprocess.run([
            "cmd.exe", "/c", str(d8),
            "--lib", str(android_jar),
            "--output", str(dex_dir),
            *class_files,
        ], check=True)

        # 5. Add classes.dex into base APK
        with zipfile.ZipFile(unaligned, "a", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(dex_dir / "classes.dex", "classes.dex")

        # 6. Zipalign & Sign with debug keystore
        aligned = tmp / "aligned.apk"
        subprocess.run([str(zipalign), "-f", "4", str(unaligned), str(aligned)], check=True)

        ks = tmp / "debug.keystore"
        subprocess.run([
            str(keytool), "-genkeypair", "-v",
            "-keystore", str(ks),
            "-storepass", "android", "-keypass", "android",
            "-alias", "androiddebugkey",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=WinArchBench,O=WinArch,C=US",
        ], check=True, capture_output=True)

        OUT_APK.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "cmd.exe", "/c", str(apksigner), "sign",
            "--ks", str(ks),
            "--ks-pass", "pass:android",
            "--key-pass", "pass:android",
            "--out", str(OUT_APK),
            str(aligned),
        ], check=True)

    print(f"Built signed owned APK: {OUT_APK} ({OUT_APK.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
