"""Decode the embedded resource as inert bytes; never executes Lua/native code."""
import collections
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from resolve_hotgirl_pic import BASE, ELF, save


def rol(v, bits):
    return ((v << bits) | (v >> (32-bits))) & 0xffffffff


def hchacha20(key, nonce):
    x = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key) + struct.unpack("<4I", nonce))
    def quarter(a, b, c, d):
        x[a] = (x[a]+x[b]) & 0xffffffff
        x[d] = rol(x[d] ^ x[a], 16)
        x[c] = (x[c]+x[d]) & 0xffffffff
        x[b] = rol(x[b] ^ x[c], 12)
        x[a] = (x[a]+x[b]) & 0xffffffff
        x[d] = rol(x[d] ^ x[a], 8)
        x[c] = (x[c]+x[d]) & 0xffffffff
        x[b] = rol(x[b] ^ x[c], 7)
    for _ in range(10):
        for row in ((0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15),
                    (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14)):
            quarter(*row)
    return struct.pack("<8I", *(x[i] for i in (0,1,2,3,12,13,14,15)))


def unlock(key, nonce, tag, cipher, ad=b""):
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(
        b"\0"*4+nonce[16:], cipher+tag, ad)


def domain(key, text, size):
    return hashlib.blake2b(text, key=key, digest_size=size).digest()


def main():
    # Published HChaCha20 test vector; no application code is involved.
    known = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    assert known.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    im = ELF(BASE/"elf_copies/libhotgirl-x86.so")
    checks = json.loads((BASE/"deep_static/hotgirl_resource_crypto_checks.json").read_text(encoding="utf8"))
    if checks["artifact_sha256"] != im.sha or not checks["passed"]:
        raise ValueError("missing crypto slice known-answer proof")
    private_key = bytes.fromhex(checks["checks"][1]["derived_key_hex"])
    start, end = 0xebe208, 0x11f9d21
    blob = im.read_file(start, end-start)
    footer = blob[-0x70:]
    shared = X25519PrivateKey.from_private_bytes(private_key).exchange(
        X25519PublicKey.from_public_bytes(footer[:32]))
    footer_key = domain(shared, b"w7Qk2a", 32)
    secret = unlock(footer_key, footer[0x20:0x38], footer[0x38:0x48], footer[0x48:0x68], footer[:32])
    body_size = int.from_bytes(domain(secret, b"fL8x", 8), "little") ^ int.from_bytes(footer[0x68:], "little")
    assert body_size + 0xb0 == len(blob)
    print("Footer authentication and exact body size matched", body_size, flush=True)
    state = domain(secret, b"c0Rm9b", 32)
    cursor = 0
    rows = []
    output = BASE/"resource_recovered"
    output.mkdir(exist_ok=True)
    while cursor < body_size:
        record = 0x40+cursor
        meta_tag = blob[record:record+16]
        meta = unlock(domain(state, b"hK4p", 32), domain(state, b"hN5s", 24),
                      meta_tag, blob[record+16:record+36])
        name_hash, flags, original, stored = struct.unpack("<QIII", meta)
        if record+52+stored > len(blob)-112:
            raise ValueError("record crosses body/footer boundary")
        data_tag = blob[record+36:record+52]
        key, nonce = domain(state, b"pK6t", 32), domain(state, b"pN7u", 24)
        data = unlock(key, nonce, data_tag, blob[record+52:record+52+stored])
        if flags & 1:
            dec = zlib.decompressobj()
            plain = dec.decompress(data, 32*1024*1024+1)
            if len(plain) > 32*1024*1024 or not dec.eof or dec.unused_data:
                raise ValueError("bounded zlib stream validation failed")
            if len(plain) != original:
                raise ValueError("declared zlib output length mismatch")
        else:
            plain = data
        path = output/f"{name_hash:016x}.bin"
        if path.exists() and path.read_bytes() != plain:
            raise ValueError("existing output differs")
        path.write_bytes(plain)
        rows.append({
            "index": len(rows), "name_hash_u64": f"0x{name_hash:016x}", "flags": flags,
            "original_bytes": original, "stored_bytes": stored, "decoded_bytes": len(plain),
            "record_offset": hex(record), "record_elf_va": hex(start+record),
            "payload_elf_va": hex(start+record+52), "payload_end_exclusive": hex(start+record+52+stored),
            "metadata_authenticated": True, "payload_authenticated": True,
            "zlib": bool(flags & 1), "sha256": hashlib.sha256(plain).hexdigest(),
            "path": str(path.relative_to(BASE)), "prefix_hex": plain[:16].hex(),
        })
        state = hashlib.blake2b(state+meta_tag+data_tag, digest_size=32).digest()
        cursor += 52+stored
    assert cursor == body_size
    result = {
        "artifact_sha256": im.sha, "native_payload_execution": False,
        "method": "static Python X25519, HChaCha20 and OpenSSL ChaCha20Poly1305; zlib bytes only",
        "signature": {"offset": 0, "bytes": 64, "verified": False,
                      "qualification": "native verifier observed statically; independent signature check not implemented"},
        "archive": {"start": hex(start), "end_exclusive": hex(end), "bytes": len(blob),
                    "sha256": hashlib.sha256(blob).hexdigest(), "body_offset": "0x40",
                    "body_bytes": body_size, "footer_offset": hex(len(blob)-112), "footer_bytes": 112,
                    "footer_authenticated": True, "exact_body_consumption": True,
                    "hchacha20_known_answer": True},
        "static_key": {"rodata_seed_va": "0x66efa", "password": "kht2auto-mdx",
                       "password_argument_bytes": 12, "password_includes_trailing_NUL": False,
                       "derived_x25519_private_bytes": private_key.hex(),
                       "derivation": "rodata32 XOR BLAKE2b(key=password12, message=oB3z, digest_size=64)[:32]"},
        "record_count": len(rows), "decoded_total_bytes": sum(r["decoded_bytes"] for r in rows),
        "flags_counts": dict(collections.Counter(r["flags"] for r in rows)),
        "records": rows,
        "limitations": ["Hash-only filenames pending resource-name hash mapping",
                        "Decrypted resource bytes are inert evidence; no Lua, VM or native handler executed",
                        "AEAD verifies internal consistency, not publisher identity"],
    }
    save(BASE/"deep_static/hotgirl_embedded_archive.json", result)
    print(json.dumps({k: v for k, v in result.items() if k not in ("records", "static_key")}, indent=2))


if __name__ == "__main__":
    main()
