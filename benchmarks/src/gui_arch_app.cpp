// FQ.05 Owned Win32 C++ GUI Application Architecture Fixture (MSVC x86 & x64)
// Covers: Dialog, Menu, Icon, StringTable, Controls, Event Handlers, Message Dispatch,
// Worker Thread (CreateThread), Timer (SetTimer + WM_TIMER), INI Config Read/Write,
// Classes with Inheritance & Virtual Methods, and Callbacks (DialogProc, WindowProc, ThreadProc, TimerProc).

#include <windows.h>
#include <cstdint>
#include <cwchar>

#define IDI_ARCH_APP       101
#define IDR_ARCH_MENU      102
#define IDD_ARCH_MAIN      103

#define IDC_INPUT_EDIT     1001
#define IDC_ENABLE_WORKER  1002
#define IDC_LOG_LIST       1003
#define IDC_BTN_RUN        1004
#define IDC_BTN_SAVE       1005
#define IDC_STATUS_LABEL   1006

#define IDM_RUN_TASK       40001
#define IDM_SAVE_CFG       40002
#define IDM_EXIT           40003

#define IDS_APP_TITLE      201
#define IDS_STATUS_READY   202
#define IDS_CFG_SECTION    203

#define IDT_HEARTBEAT      1

class IConfigStore {
public:
    virtual ~IConfigStore() = default;
    virtual uint32_t load_interval(const wchar_t* ini_path) const = 0;
    virtual bool save_interval(const wchar_t* ini_path, uint32_t value) const = 0;
};

class IniConfigStore : public IConfigStore {
    wchar_t section_[32];
public:
    IniConfigStore() {
        lstrcpynW(section_, L"WinArchGui", 32);
    }
    ~IniConfigStore() override = default;

    __declspec(noinline) uint32_t load_interval(const wchar_t* ini_path) const override {
        return static_cast<uint32_t>(GetPrivateProfileIntW(section_, L"IntervalMs", 250, ini_path));
    }

    __declspec(noinline) bool save_interval(const wchar_t* ini_path, uint32_t value) const override {
        wchar_t buf[32] = {0};
        wsprintfW(buf, L"%u", value);
        return WritePrivateProfileStringW(section_, L"IntervalMs", buf, ini_path) != FALSE;
    }
};

class IAppController {
public:
    virtual ~IAppController() = default;
    virtual INT_PTR on_command(HWND hwnd, WORD cmd_id) = 0;
    virtual uint32_t on_timer_tick(HWND hwnd) = 0;
};

class AppController : public IAppController {
    const IConfigStore* store_;
    uint32_t tick_count_;
    uint32_t interval_ms_;
    wchar_t ini_path_[MAX_PATH];
public:
    explicit AppController(const IConfigStore* store)
        : store_(store), tick_count_(0), interval_ms_(250) {
        GetTempPathW(MAX_PATH, ini_path_);
        lstrcatW(ini_path_, L"winarch_gui_arch.ini");
    }
    ~AppController() override = default;

    __declspec(noinline) void init_session(HWND hwnd) {
        interval_ms_ = store_->load_interval(ini_path_);
        wchar_t title[128] = {0};
        LoadStringW(GetModuleHandleW(nullptr), IDS_APP_TITLE, title, 128);
        SetWindowTextW(hwnd, title);
        SetDlgItemInt(hwnd, IDC_INPUT_EDIT, interval_ms_, FALSE);
    }

    __declspec(noinline) uint32_t compute_worker_digest(uint32_t seed) const {
        return ((seed ^ 0x5A5Au) * 31u) + interval_ms_;
    }

    __declspec(noinline) INT_PTR on_command(HWND hwnd, WORD cmd_id) override {
        switch (cmd_id) {
            case IDC_BTN_SAVE:
            case IDM_SAVE_CFG: {
                BOOL ok = FALSE;
                UINT val = GetDlgItemInt(hwnd, IDC_INPUT_EDIT, &ok, FALSE);
                if (ok && val >= 50) {
                    interval_ms_ = val;
                    store_->save_interval(ini_path_, interval_ms_);
                }
                return TRUE;
            }
            case IDC_BTN_RUN:
            case IDM_RUN_TASK:
                SetDlgItemTextW(hwnd, IDC_STATUS_LABEL, L"Status: Running");
                return TRUE;
            case IDOK:
            case IDCANCEL:
            case IDM_EXIT:
                KillTimer(hwnd, IDT_HEARTBEAT);
                EndDialog(hwnd, static_cast<INT_PTR>(tick_count_));
                return TRUE;
            default:
                return FALSE;
        }
    }

    __declspec(noinline) uint32_t on_timer_tick(HWND hwnd) override {
        ++tick_count_;
        if (hwnd) {
            wchar_t msg[64] = {0};
            wsprintfW(msg, L"Heartbeat #%u", tick_count_);
            SetDlgItemTextW(hwnd, IDC_STATUS_LABEL, msg);
        }
        return tick_count_;
    }

    uint32_t interval_ms() const { return interval_ms_; }
    const wchar_t* ini_path() const { return ini_path_; }
};

static IniConfigStore g_store;
static AppController g_app(&g_store);

static DWORD WINAPI WorkerThreadProc(LPVOID param) {
    uint32_t seed = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    return g_app.compute_worker_digest(seed);
}

static VOID CALLBACK HeartbeatTimerProc(HWND hwnd, UINT, UINT_PTR, DWORD) {
    g_app.on_timer_tick(hwnd);
}

static LRESULT CALLBACK StatusPanelWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_SETTEXT) {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static INT_PTR CALLBACK ArchDialogProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    (void)lparam;
    switch (msg) {
        case WM_INITDIALOG: {
            g_app.init_session(hwnd);
            SetTimer(hwnd, IDT_HEARTBEAT, g_app.interval_ms(), HeartbeatTimerProc);
            HANDLE th = CreateThread(nullptr, 0, WorkerThreadProc, reinterpret_cast<LPVOID>(7), 0, nullptr);
            if (th) CloseHandle(th);
            return TRUE;
        }
        case WM_TIMER:
            g_app.on_timer_tick(hwnd);
            return TRUE;
        case WM_COMMAND:
            return g_app.on_command(hwnd, LOWORD(wparam));
        default:
            return FALSE;
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR cmdline, int) {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = StatusPanelWndProc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"WinArchStatusPanel";
    RegisterClassExW(&wc);

    if (cmdline && wcsstr(cmdline, L"--selftest") != nullptr) {
        wchar_t title[128] = {0};
        LoadStringW(hinst, IDS_APP_TITLE, title, 128);
        g_store.save_interval(g_app.ini_path(), 333);
        uint32_t loaded = g_store.load_interval(g_app.ini_path());
        DeleteFileW(g_app.ini_path());
        HANDLE th = CreateThread(nullptr, 0, WorkerThreadProc, reinterpret_cast<LPVOID>(5), 0, nullptr);
        DWORD exit_code = 0;
        if (th) {
            WaitForSingleObject(th, 2000);
            GetExitCodeThread(th, &exit_code);
            CloseHandle(th);
        }
        return (title[0] != 0 && loaded == 333 && exit_code != 0) ? 0 : 1;
    }
    return static_cast<int>(DialogBoxParamW(hinst, MAKEINTRESOURCEW(IDD_ARCH_MAIN), nullptr, ArchDialogProc, 0));
}
