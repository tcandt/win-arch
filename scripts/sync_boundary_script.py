"""Generate the reviewable guest-only boundary observer from the packaged template."""
from pathlib import Path
from winarch_mcp.adapters.frida_bridge import make_script

ROOT = Path(__file__).resolve().parents[1]
output = ROOT / "tools/frida_scripts/360auto_boundary.js"
output.parent.mkdir(parents=True, exist_ok=True)
snapshot = "\n" + (ROOT / "src/winarch_mcp/frida_scripts/mapped_image.js").read_text(encoding="utf8")
output.write_text(make_script("api_boundary", 20000) + snapshot, encoding="utf8")
print(output)
