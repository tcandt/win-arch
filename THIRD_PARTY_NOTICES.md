# Third-Party Notices & Engine Licensing

Win-Arch (`WinArch-MCP`) itself is licensed under the **MIT License** (see `LICENSE`).
The independent reverse engineering engines orchestrated or integrated by Win-Arch remain subject to their respective upstream licenses and are NOT redistributed in the source repository (installed separately via `scripts/install_*.ps1` or PyPI).

| Component / Engine | Upstream Repository / Source | License | Redistribution Note |
| --- | --- | --- | --- |
| Ghidra | https://github.com/NationalSecurityAgency/ghidra | Apache-2.0 | Installed via portable installer |
| GhidraMCP | https://github.com/LaurieWired/GhidraMCP | Apache-2.0 | Optional MCP bridge |
| LIEF | https://github.com/lief-project/LIEF | Apache-2.0 | Python wheel |
| pefile | https://github.com/erocarrera/pefile | MIT | Python wheel |
| Detect It Easy (DIE) | https://github.com/horsicq/DIE-engine | MIT | Installed via portable installer |
| Capstone | https://github.com/capstone-engine/capstone | BSD-3-Clause | Python wheel |
| Rizin | https://github.com/rizinorg/rizin | LGPL-3.0 | Installed via portable installer |
| Avast RetDec | https://github.com/avast/retdec | MIT | Installed via portable installer (requires OpenSSL 1.1 runtime on Windows) |
| FLARE capa | https://github.com/mandiant/capa | Apache-2.0 | Installed via portable installer |
| FLARE FLOSS | https://github.com/mandiant/flare-floss | Apache-2.0 | Installed via portable installer |
| YARA-X | https://github.com/VirusTotal/yara-x | BSD-3-Clause | Python wheel |
| ILSpy (`ilspycmd`) | https://github.com/icsharpcode/ILSpy | MIT | Installed via `dotnet tool` |
| dnSpyEx | https://github.com/dnSpyEx/dnSpy | GPL-3.0 | Installed separately (GUI) |
| JADX | https://github.com/skylot/jadx | Apache-2.0 | Installed via portable installer |
| Apktool | https://github.com/iBotPeaches/Apktool | Apache-2.0 | Installed via portable installer |
| Unicorn Engine | https://github.com/unicorn-engine/unicorn | GPL-2.0 | Isolated worker / Python wheel |
| angr | https://github.com/angr/angr | BSD-2-Clause | Python wheel |
| Triton | https://github.com/JonathanSalwan/Triton | Apache-2.0 | Python wheel |
| Frida | https://github.com/frida/frida | wxWindows-3.1 | Python wheel |
| x64dbg / x32dbg | https://github.com/x64dbg/x64dbg | GPL-3.0 | Installed separately |
| pe-sieve | https://github.com/hasherezade/pe-sieve | BSD-2-Clause | Installed via portable installer |
| Z3 | https://github.com/Z3Prover/z3 | MIT | Python wheel |
| Resource Hacker | https://www.angusj.com/resourcehacker/ | Proprietary Freeware | NOT redistributed; optional user-installed fallback |
