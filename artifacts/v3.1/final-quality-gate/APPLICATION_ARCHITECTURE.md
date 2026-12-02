# FQ.05 — Win32 C++ GUI Application Architecture Blueprint

Pipeline: `Binary -> Resource Inventory -> Function Discovery -> Event Handler Mapping -> Class Graph -> Call Graph -> Architecture Blueprint`.
Every link is cross-referenced against the owned `gui_arch_app.cpp/.rc` source and MSVC `.map`; links not directly verified by binary evidence are marked `INFERRED` or `UNKNOWN`.

## `gui_arch_msvc_x86_release` (`gui_arch_msvc_x86_release.exe`)
- **Resources Extracted**: `6` entries (`{'RT_ICON': 1, 'RT_MENU': 1, 'RT_DIALOG': 1, 'RT_STRING': 1, 'RT_GROUP_ICON': 1, 'RT_VERSION': 1}`)
  - Dialogs decoded: `1` (ID `103` with `7` controls)
  - Menus decoded: `1`
  - Strings decoded: `3`
- **User Functions Recovered**: `30/30` (`100.0%`)
- **C++ Classes Matched**: `['IConfigStore', 'IniConfigStore', 'IAppController', 'AppController']`
- **Event Handler & Callback Mapping**:
  - `DialogProc (IDD_ARCH_MAIN=103)`: status=`DIRECTLY_VERIFIED`, rva=`0x9d50`
  - `WorkerThread (WorkerThreadProc)`: status=`DIRECTLY_VERIFIED`, rva=`0x9e60`
  - `TimerCallback (HeartbeatTimerProc)`: status=`DIRECTLY_VERIFIED`, rva=`0x9e10`
  - `WindowProc (StatusPanelWndProc via WNDCLASSEXW)`: status=`DIRECTLY_VERIFIED`, rva=`0x9e30`
  - `INI Configuration Read/Write (IniConfigStore)`: status=`DIRECTLY_VERIFIED`, rva=`None`

## `gui_arch_msvc_x64_release` (`gui_arch_msvc_x64_release.exe`)
- **Resources Extracted**: `6` entries (`{'RT_ICON': 1, 'RT_MENU': 1, 'RT_DIALOG': 1, 'RT_STRING': 1, 'RT_GROUP_ICON': 1, 'RT_VERSION': 1}`)
  - Dialogs decoded: `1` (ID `103` with `7` controls)
  - Menus decoded: `1`
  - Strings decoded: `3`
- **User Functions Recovered**: `30/30` (`100.0%`)
- **C++ Classes Matched**: `['IConfigStore', 'IniConfigStore', 'IAppController', 'AppController']`
- **Event Handler & Callback Mapping**:
  - `DialogProc (IDD_ARCH_MAIN=103)`: status=`DIRECTLY_VERIFIED`, rva=`0x9e70`
  - `WorkerThread (WorkerThreadProc)`: status=`DIRECTLY_VERIFIED`, rva=`0x9f90`
  - `TimerCallback (HeartbeatTimerProc)`: status=`DIRECTLY_VERIFIED`, rva=`0x9f60`
  - `WindowProc (StatusPanelWndProc via WNDCLASSEXW)`: status=`DIRECTLY_VERIFIED`, rva=`0x9f80`
  - `INI Configuration Read/Write (IniConfigStore)`: status=`DIRECTLY_VERIFIED`, rva=`None`
