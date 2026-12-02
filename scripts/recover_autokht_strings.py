"""Adapt the reviewed bounded string interpreter to AutoKHT's PE coordinates."""

import argparse
import json
from pathlib import Path

import recover_core_strings as core


class FileBackedImage(core.PEImage):
    overlay = {}

    def read(self, va, size):
        for section in self.pe.sections:
            start = self.base + section.VirtualAddress
            if start <= va < start + max(section.Misc_VirtualSize, section.SizeOfRawData):
                relative = va - start
                if relative >= section.SizeOfRawData:
                    if all(va+n in self.overlay for n in range(size)):
                        return bytes(self.overlay[va+n] for n in range(size))
                    raise ValueError(f"uninitialized virtual-tail read {va:#x}")
                count = min(size, section.SizeOfRawData - relative)
                offset = section.PointerToRawData + relative
                return self.bytes[offset:offset+count]
        raise ValueError(f"unmapped read {va:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bss-overlay", type=Path,
                        help="Hash-bound constants.json from recover_mpk_bss_constants.py")
    args = parser.parse_args()
    overlay_sha = None
    if args.bss_overlay:
        import hashlib
        payload = args.bss_overlay.read_bytes()
        constants = json.loads(payload)
        if constants["target_sha256"] != hashlib.sha256(args.target.read_bytes()).hexdigest():
            raise ValueError("BSS overlay belongs to a different artifact")
        if constants["conflicts"]:
            raise ValueError("Conflicting initializer writes require review")
        FileBackedImage.overlay = {int(va,16): row["value"] for va,row in constants["overlay"].items()}
        overlay_sha = hashlib.sha256(payload).hexdigest()
    core.PEImage = FileBackedImage
    image = FileBackedImage(args.target)
    text = next(s for s in image.pe.sections if s.Name.rstrip(b"\0") == b".text")
    data = next(s for s in image.pe.sections if s.Name.rstrip(b"\0") == b".data")
    core.PRODUCT_LO = image.base + text.VirtualAddress
    core.PRODUCT_HI = core.PRODUCT_LO + min(text.Misc_VirtualSize, text.SizeOfRawData)
    core.DATA_LO = image.base + data.VirtualAddress
    core.DATA_HI = core.DATA_LO + data.SizeOfRawData
    core.source_files = lambda root: []
    # The interpreter reads blob bytes as data, never executes or lifts .data.
    result = core.recover(args.target.resolve(), args.output.resolve(), core.ROOT)
    result["bss_overlay_sha256"] = overlay_sha
    result["bss_overlay_bytes"] = len(FileBackedImage.overlay)
    result["limitations"].append(
        "Virtual-tail reads require explicit independently recovered initializer bytes; no assumed BSS defaults.")
    args.output.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding="utf-8")
    print(json.dumps({"statistics": result["statistics"],
                      "unclassified_fnv_seed_count": len(result["decoder_discovery"]["unclassified_fnv_seed_occurrences"]),
                      "unresolved_call_count": len(result["decoder_discovery"]["unresolved_call_arguments"]),
                      "errors": [r for r in result["records"] if r.get("error")][:8]},
                     ensure_ascii=True, indent=2), flush=True)


if __name__ == "__main__":
    main()
