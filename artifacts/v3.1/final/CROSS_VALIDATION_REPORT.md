# Win-Arch 3.1 Consolidated Cross-Validation Report


---

# Cross-Validation Report: `C:\Users\TINH-NGUYEN\Music\mcp\benchmarks\bin\native_core_msvc_x86_release.exe`

- **Overall Confidence / Status**: `CROSS_VALIDATED`
- **Total Disagreements**: `0`
- **Address Space Reconciliation**: `VERIFIED` (`PE32` / `x86`, image_base=`0x400000`)

## 1. Structural Cross-Check (pefile <-> LIEF <-> DIE)

| Field | Values | Match | Confidence |
| --- | --- | --- | --- |
| `architecture` | `{'pefile': 'x86', 'lief': 'x86', 'address_space': 'x86'}` | `True` | `CROSS_VALIDATED` |
| `bitness` | `{'pefile': 32, 'lief': 32, 'address_space': 32}` | `True` | `CROSS_VALIDATED` |
| `image_base` | `{'pefile': '0x400000', 'lief': '0x400000', 'address_space': '0x400000'}` | `True` | `CROSS_VALIDATED` |
| `entry_point_va` | `{'pefile': '0x401a00', 'lief': '0x401a00', 'address_space': '0x401a00'}` | `True` | `CROSS_VALIDATED` |
| `section_count` | `{'pefile': 5, 'lief': 5}` | `True` | `CROSS_VALIDATED` |
| `import_dlls_regular` | `{'pefile_regular': 1, 'lief': 1, 'pefile_delay_load': 0}` | `True` | `CROSS_VALIDATED` |
| `export_count` | `{'pefile': 4, 'lief': 4}` | `True` | `CROSS_VALIDATED` |

## 2. Function Cross-Validation (Ghidra <-> Rizin)
- Ghidra functions: `150`
- Rizin functions: `43`
- Exact RVA entry matches: `20`
- Range overlaps (boundary disagreement): `0`
- Ghidra-only: `130` | Rizin-only: `23`

## 3. Instruction Byte Verification (Capstone <-> Disk Mapped Bytes)
- Status: `DIRECTLY_VERIFIED` — verified `40/40` instructions

## 4. Semantic Ground-Truth Validation
- Ground truth provided: `True` (status=`VERIFIED`)

## 5. Engine Disagreements
- None recorded.


---

# Cross-Validation Report: `C:\Users\TINH-NGUYEN\Music\mcp\benchmarks\bin\native_core_msvc_x64_release.exe`

- **Overall Confidence / Status**: `CROSS_VALIDATED`
- **Total Disagreements**: `0`
- **Address Space Reconciliation**: `VERIFIED` (`PE32+` / `x64`, image_base=`0x140000000`)

## 1. Structural Cross-Check (pefile <-> LIEF <-> DIE)

| Field | Values | Match | Confidence |
| --- | --- | --- | --- |
| `architecture` | `{'pefile': 'x64', 'lief': 'x64', 'address_space': 'x64'}` | `True` | `CROSS_VALIDATED` |
| `bitness` | `{'pefile': 64, 'lief': 64, 'address_space': 64}` | `True` | `CROSS_VALIDATED` |
| `image_base` | `{'pefile': '0x140000000', 'lief': '0x140000000', 'address_space': '0x140000000'}` | `True` | `CROSS_VALIDATED` |
| `entry_point_va` | `{'pefile': '0x140001ae0', 'lief': '0x140001ae0', 'address_space': '0x140001ae0'}` | `True` | `CROSS_VALIDATED` |
| `section_count` | `{'pefile': 6, 'lief': 6}` | `True` | `CROSS_VALIDATED` |
| `import_dlls_regular` | `{'pefile_regular': 1, 'lief': 1, 'pefile_delay_load': 0}` | `True` | `CROSS_VALIDATED` |
| `export_count` | `{'pefile': 4, 'lief': 4}` | `True` | `CROSS_VALIDATED` |

## 2. Function Cross-Validation (Ghidra <-> Rizin)
- Ghidra functions: `150`
- Rizin functions: `6`
- Exact RVA entry matches: `6`
- Range overlaps (boundary disagreement): `0`
- Ghidra-only: `144` | Rizin-only: `0`

## 3. Instruction Byte Verification (Capstone <-> Disk Mapped Bytes)
- Status: `DIRECTLY_VERIFIED` — verified `40/40` instructions

## 4. Semantic Ground-Truth Validation
- Ground truth provided: `True` (status=`VERIFIED`)

## 5. Engine Disagreements
- None recorded.


---

# Cross-Validation Report: `C:\Users\TINH-NGUYEN\Music\mcp\benchmarks\bin\gui_dialog_msvc_x86_release.exe`

- **Overall Confidence / Status**: `CROSS_VALIDATED`
- **Total Disagreements**: `0`
- **Address Space Reconciliation**: `VERIFIED` (`PE32` / `x86`, image_base=`0x400000`)

## 1. Structural Cross-Check (pefile <-> LIEF <-> DIE)

| Field | Values | Match | Confidence |
| --- | --- | --- | --- |
| `architecture` | `{'pefile': 'x86', 'lief': 'x86', 'address_space': 'x86'}` | `True` | `CROSS_VALIDATED` |
| `bitness` | `{'pefile': 32, 'lief': 32, 'address_space': 32}` | `True` | `CROSS_VALIDATED` |
| `image_base` | `{'pefile': '0x400000', 'lief': '0x400000', 'address_space': '0x400000'}` | `True` | `CROSS_VALIDATED` |
| `entry_point_va` | `{'pefile': '0x401840', 'lief': '0x401840', 'address_space': '0x401840'}` | `True` | `CROSS_VALIDATED` |
| `section_count` | `{'pefile': 6, 'lief': 6}` | `True` | `CROSS_VALIDATED` |
| `import_dlls_regular` | `{'pefile_regular': 2, 'lief': 2, 'pefile_delay_load': 0}` | `True` | `CROSS_VALIDATED` |
| `export_count` | `{'pefile': 0, 'lief': 0}` | `True` | `CROSS_VALIDATED` |

## 2. Function Cross-Validation (Ghidra <-> Rizin)
- Ghidra functions: `150`
- Rizin functions: `40`
- Exact RVA entry matches: `26`
- Range overlaps (boundary disagreement): `0`
- Ghidra-only: `124` | Rizin-only: `14`

## 3. Instruction Byte Verification (Capstone <-> Disk Mapped Bytes)
- Status: `DIRECTLY_VERIFIED` — verified `40/40` instructions

## 4. Semantic Ground-Truth Validation
- Ground truth provided: `True` (status=`VERIFIED`)

## 5. Engine Disagreements
- None recorded.


---

# Cross-Validation Report: `C:\Users\TINH-NGUYEN\Music\mcp\benchmarks\bin\native_core_clang_x64_release.exe`

- **Overall Confidence / Status**: `CROSS_VALIDATED`
- **Total Disagreements**: `0`
- **Address Space Reconciliation**: `VERIFIED` (`PE32+` / `x64`, image_base=`0x140000000`)

## 1. Structural Cross-Check (pefile <-> LIEF <-> DIE)

| Field | Values | Match | Confidence |
| --- | --- | --- | --- |
| `architecture` | `{'pefile': 'x64', 'lief': 'x64', 'address_space': 'x64'}` | `True` | `CROSS_VALIDATED` |
| `bitness` | `{'pefile': 64, 'lief': 64, 'address_space': 64}` | `True` | `CROSS_VALIDATED` |
| `image_base` | `{'pefile': '0x140000000', 'lief': '0x140000000', 'address_space': '0x140000000'}` | `True` | `CROSS_VALIDATED` |
| `entry_point_va` | `{'pefile': '0x1400013d0', 'lief': '0x1400013d0', 'address_space': '0x1400013d0'}` | `True` | `CROSS_VALIDATED` |
| `section_count` | `{'pefile': 14, 'lief': 14}` | `True` | `CROSS_VALIDATED` |
| `import_dlls_regular` | `{'pefile_regular': 11, 'lief': 11, 'pefile_delay_load': 0}` | `True` | `CROSS_VALIDATED` |
| `export_count` | `{'pefile': 4, 'lief': 4}` | `True` | `CROSS_VALIDATED` |

## 2. Function Cross-Validation (Ghidra <-> Rizin)
- Ghidra functions: `0`
- Rizin functions: `102`
- Exact RVA entry matches: `0`
- Range overlaps (boundary disagreement): `0`
- Ghidra-only: `0` | Rizin-only: `0`

## 3. Instruction Byte Verification (Capstone <-> Disk Mapped Bytes)
- Status: `DIRECTLY_VERIFIED` — verified `28/28` instructions

## 4. Semantic Ground-Truth Validation
- Ground truth provided: `False` (status=`NOT_APPLICABLE`)

## 5. Engine Disagreements
- None recorded.
