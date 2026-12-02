# FQ.09 — Secondary Decompiler Decision

- **Decision**: `KEEP_RETDEC_AS_OPTIONAL_UNAVAILABLE_PROVIDER`
- **Observed Blocker**: Imports libcrypto-1_1-x64.dll (OpenSSL 1.1 EOL), absent on modern Windows; exits 0xC0000135.
- **Rationale**: RetDec remains cleanly integrated as an optional secondary provider and honestly reports UNAVAILABLE (missing_runtime_dll) without downloading untrusted DLLs or altering Windows system DLLs. Ghidra 12.2 Headless serves as Primary Decompiler, cross-validated independently by Capstone, Rizin, LLVM objdump, and Unicorn emulation.
