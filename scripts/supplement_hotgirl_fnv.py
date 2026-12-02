"""Verify the one formerly dynamic FNV call without changing prior catalogs."""
import hashlib
import json
import sys

sys.dont_write_bytecode = True
from recover_hotgirl_strings import BlobCPU, discover, render
from resolve_hotgirl_pic import BASE, ELF, save


def main():
    im = ELF(BASE / "elf_copies/libhotgirl-x86.so")
    overlay_path = BASE / "deep_static/hotgirl_bss_overlay.json"
    overlay = {
        int(k, 16): v
        for k, v in json.loads(overlay_path.read_text(encoding="utf8"))["overlay"].items()
    }
    templates, _, _ = discover(im)
    args = {
        "caller": "0x806164", "call_site": "0x8063d0",
        "decoder": "0x85f3f0", "source": "0xeb1344", "cache": "0x11fe04c",
        "argument_authority": "local PIC and stack trace; complete FNV validation below",
        "source_instruction": "0x8062f4", "cache_instruction": "0x806302",
    }
    raw, proof = BlobCPU(im, templates[0x85f3f0], args, overlay).run()
    result = {
        "artifact_sha256": im.sha, "overlay_sha256": hashlib.sha256(overlay_path.read_bytes()).hexdigest(),
        "coordinate_system": "ELF VA at bias zero", "native_payload_execution": False,
        "method": "bounded offline instruction interpretation; imports and system operations rejected",
        "additional_strings": [{**args, **proof, **render(raw), "bytes": len(raw),
                                "decoded_sha256": hashlib.sha256(raw).hexdigest()}],
        "correction": "0x85f3f0 has a constant local source at its sole inventoried direct call; prior dynamic-source characterization was incomplete",
        "prior_catalog_modified": False,
    }
    save(BASE / "deep_static/hotgirl_fnv_supplement.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
