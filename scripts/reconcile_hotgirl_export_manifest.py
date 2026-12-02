"""Separate generated source preambles from actual Ghidra diagnostics."""
from __future__ import annotations

import hashlib
import json
import re
import sys

sys.dont_write_bytecode = True
from resolve_hotgirl_pic import BASE, EXPECTED, save


def main():
    path = BASE / "deep_static/mvmp_executor_decompile_manifest.json"
    result = json.loads(path.read_text(encoding="utf8"))
    assert result["original_binary_sha256"] == EXPECTED
    assert len(result["functions"]) == 20
    for row in result["functions"]:
        raw = (BASE / row["c_path"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == row["c_sha256"]
        comments = re.findall(r"/\*.*?\*/", raw.decode("utf8"), re.S)
        row["source_preamble_comments"] = [
            comment for comment in comments if comment.startswith("/* Ghidra approximation;")
        ]
        row["decompiler_warning_comments"] = [
            comment for comment in comments if re.search(r"\b(?:WARNING|ERROR)\b", comment)
        ]
        row["decompiler_warning_count"] = len(row["decompiler_warning_comments"])
    result["diagnostic_comment_policy"] = (
        "Case-sensitive whole-word WARNING/ERROR comments; generated Ghidra approximation "
        "preambles retained separately and excluded from diagnostic counts."
    )
    save(path, result)
    print(json.dumps({
        "functions": len(result["functions"]),
        "warning_comments": sum(r["decompiler_warning_count"] for r in result["functions"]),
        "source_C_bytes_changed": False,
    }, indent=2))


if __name__ == "__main__":
    main()
