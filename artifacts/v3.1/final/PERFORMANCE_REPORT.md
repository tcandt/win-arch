# Win-Arch 3.1 Performance Report

Benchmark target: `native_core_msvc_x86_release.exe` (119808 bytes)

| Engine | Cold Run (s) | Warm Run (s) | Peak Python RAM (MB) | Status |
| --- | --- | --- | --- | --- |
| `pefile_die` | 0.8556 | 0.7156 | 1.494 | `VERIFIED` |
| `lief` | 0.0075 | 0.0075 | 1.271 | `VERIFIED` |
| `yara_x` | 0.0273 | 0.0132 | 1.366 | `VERIFIED` |
| `capstone` | 0.1698 | 0.1695 | 1.242 | `VERIFIED` |
| `static_strings` | 0.047 | 0.0493 | 1.36 | `VERIFIED` |
