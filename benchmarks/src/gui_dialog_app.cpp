// Win-Arch 3.1 Owned PE32 Win32 GUI C++ Benchmark Fixture
// Includes MSVC RTTI, VTables, Win32 Dialog Resource, VersionInfo, StringTable, and UI API imports.

#include <windows.h>
#include <cstdint>
#include <cstdio>

#define IDD_WINARCH_DIALOG 101
#define IDC_STATUS_TEXT    1001
#define IDS_APP_TITLE      201

class IWindowController {
public:
    virtual ~IWindowController() = default;
    virtual INT_PTR handle_command(HWND hwnd, WORD cmd_id) = 0;
    virtual const wchar_t* controller_name() const = 0;
};

class MainDialogController : public IWindowController {
    uint32_t session_flags_;
public:
    explicit MainDialogController(uint32_t flags) : session_flags_(flags) {}
    ~MainDialogController() override = default;

    __declspec(noinline) INT_PTR handle_command(HWND hwnd, WORD cmd_id) override {
        if (cmd_id == IDOK || cmd_id == IDCANCEL) {
            EndDialog(hwnd, static_cast<INT_PTR>(cmd_id ^ session_flags_));
            return TRUE;
        }
        return FALSE;
    }

    __declspec(noinline) const wchar_t* controller_name() const override {
        return L"MainDialogController";
    }
};

static MainDialogController g_controller(0x10u);

static INT_PTR CALLBACK WinArchDialogProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    (void)lparam;
    switch (msg) {
        case WM_INITDIALOG: {
            wchar_t title[128] = {0};
            LoadStringW(GetModuleHandleW(nullptr), IDS_APP_TITLE, title, 128);
            SetWindowTextW(hwnd, title);
            return TRUE;
        }
        case WM_COMMAND:
            return g_controller.handle_command(hwnd, LOWORD(wparam));
        default:
            return FALSE;
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR cmdline, int) {
    // Self-test flag avoids blocking UI during automated headless benchmarking
    if (cmdline && wcsstr(cmdline, L"--selftest") != nullptr) {
        wchar_t title[128] = {0};
        LoadStringW(hinst, IDS_APP_TITLE, title, 128);
        return (title[0] != 0 && g_controller.controller_name()[0] == L'M') ? 0 : 1;
    }
    return static_cast<int>(DialogBoxParamW(hinst, MAKEINTRESOURCEW(IDD_WINARCH_DIALOG), nullptr, WinArchDialogProc, 0));
}
