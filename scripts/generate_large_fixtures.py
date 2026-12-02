"""Generate owned 5,000-function and 10,000-function non-trivial MSVC x64 benchmark C++ sources."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "benchmarks" / "src"


def generate_cpp(count: int, out_path: Path) -> None:
    lines = [
        f"// FQ.02 Large-Binary Benchmark Fixture: {count} compiler-retained non-trivial functions",
        "#include <cstdint>",
        "#include <cstdio>",
        "",
    ]
    # Emit groups of 100 functions with a dispatcher per group so MSVC /O2 compiles quickly
    # while preserving every individual function (distinct constants + branch + volatile prevents ICF & inlining).
    for i in range(1, count + 1):
        c1 = (i * 2654435761 + 17) & 0xFFFFFFFF
        c2 = (i * 2246822519 + 31) & 0xFFFFFFFF
        sh = (i % 13) + 1
        lines.append(
            f"__declspec(noinline) extern \"C\" uint32_t wa_large_fn_{i}(uint32_t x, uint32_t y) {{\n"
            f"    volatile uint32_t k = {c1}u;\n"
            f"    uint32_t v = (x ^ k) + (y * {((i % 97) + 3)}u);\n"
            f"    if ((v & 1u) != 0u) {{\n"
            f"        v = ((v << {sh}) | (v >> {32 - sh})) ^ {c2}u;\n"
            f"    }} else {{\n"
            f"        v = (v + {i}u) * 0x45d9f3bu;\n"
            f"    }}\n"
            f"    return v ^ (uint32_t){i}u;\n"
            f"}}"
        )
    group_size = 100
    num_groups = (count + group_size - 1) // group_size
    for g in range(num_groups):
        lo = g * group_size + 1
        hi = min(count, (g + 1) * group_size)
        lines.append(f"__declspec(noinline) uint32_t wa_group_{g}(uint32_t acc) {{")
        for i in range(lo, hi + 1):
            lines.append(f"    acc = wa_large_fn_{i}(acc, {i}u);")
        lines.append("    return acc;")
        lines.append("}")

    lines.append("int main() {")
    lines.append("    uint32_t acc = 0x13572468u;")
    for g in range(num_groups):
        lines.append(f"    acc = wa_group_{g}(acc);")
    lines.append(f'    std::printf("MANY_{count}_ACC=%u\\n", acc);')
    lines.append("    return 0;")
    lines.append("}")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    generate_cpp(5000, SRC_DIR / "many_functions_5000.cpp")
    generate_cpp(10000, SRC_DIR / "many_functions_10000.cpp")
    print("Generated many_functions_5000.cpp and many_functions_10000.cpp")


if __name__ == "__main__":
    main()
