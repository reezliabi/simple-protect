#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstring>
#include <string>

#include "oxorany_include.h"
#include "vmp.h"

#ifndef BRKIDA_HPP
#define BRKIDA_HPP

#if _MSC_VER && _WIN64 == 1
#include <intrin.h>

unsigned constexpr long long const_hash(const char* input) {
    return *input ? static_cast<unsigned long long>(*input) + 33 * const_hash(input + 1) : 5381;
}

#define BRKIDA \
{ \
    constexpr unsigned __int8 stub[] = { \
        0xEB, 0x08, \
        0x48, 0x89, 0x8C, 0x24, \
        unsigned __int8((const_hash(__DATE__ __TIME__) + __COUNTER__ * __COUNTER__) % 0xFF), \
        unsigned __int8((const_hash(__DATE__ __TIME__) + __COUNTER__ * __COUNTER__) % 0xFF), \
        unsigned __int8((const_hash(__DATE__ __TIME__) + __COUNTER__ * __COUNTER__) % 0xFF), \
        unsigned __int8((const_hash(__DATE__ __TIME__) + __COUNTER__ * __COUNTER__) % 0xFF), \
        0xC3 \
    }; \
    if (!_AddressOfReturnAddress()) { \
        ((void(*)())uintptr_t(stub))(); \
        ((void(*)())uintptr_t(0x0))(); \
    } \
}
#else
#define BRKIDA
#error("BRKIDA is currently only supported on MSVC x64")
#endif

#endif // BRKIDA_HPP

namespace gaynigger {


extern const std::string fake_auth[200];
extern const std::string fake_urls[250];


bool HideThread(HANDLE thread = nullptr);

void StartRuntimeDefenseThread(HWND mainWnd);
void StartAllThreads(HWND mainWnd = nullptr);
void Bait();

bool ThreadHasDebugRegisters(bool include_dr6_dr7 = true);
bool RemoteDebuggerPresent();
bool DebuggerPresent();
bool DebugPortPresent(bool checkObjectHandle = false);
bool DebugFlagsZero();
bool HasKernelDebugger();
bool HasHardwareBreakpoints();

void ProtectionLoop();
void AntiDebugThread();
void AntiAttachThread();
void AntiDump();
void CloseXtpWindowsThread();
void ProtectionSelfThread();
bool EnvironmentOk();


bool RunStartupDefenseChecks();
bool RunRuntimeDefenseChecks();
const char* GetLastDetectionReason();
const char* GetLastDetectionDetail();
std::string BuildStartupDefenseDiagnostics();
DWORD WINAPI IntegrityWatchdogThread(LPVOID);
bool scan_analysis_tools();


namespace detail {

inline void LowerAscii(wchar_t* s) {
    if (!s) return;
    for (; *s; ++s) {
        if (*s >= L'A' && *s <= L'Z')
            *s = (wchar_t)(*s - L'A' + L'a');
    }
}

inline bool ContainsI(const wchar_t* hay, const wchar_t* needle) {
    if (!hay || !needle || !needle[0]) return false;
    wchar_t h[512] = {};
    wchar_t n[96] = {};
    lstrcpynW(h, hay, 512);
    lstrcpynW(n, needle, 96);
    LowerAscii(h);
    LowerAscii(n);
    return wcsstr(h, n) != nullptr;
}

inline HMODULE K32() {
    return GetModuleHandleW(oxorany(L"kernel32.dll"));
}

inline HMODULE Nt() {
    return GetModuleHandleW(oxorany(L"ntdll.dll"));
}

inline FARPROC Proc(HMODULE m, const char* name) {
    return (m && name) ? GetProcAddress(m, name) : nullptr;
}

inline bool FileExistsSys(const wchar_t* leaf) {
    wchar_t sys[MAX_PATH] = {};
    if (!GetSystemDirectoryW(sys, MAX_PATH) || !leaf) return false;
    wchar_t path[MAX_PATH] = {};
    wsprintfW(path, L"%s\\drivers\\%s", sys, leaf);
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool KeyExists(HKEY root, const wchar_t* sub) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return false;
    RegCloseKey(k);
    return true;
}

inline bool ProcessLeaf(const wchar_t* leaf) {
    if (!leaf || !leaf[0]) return false;
    using FnSnap = HANDLE(WINAPI*)(DWORD, DWORD);
    using FnFirst = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
    using FnNext = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
    HMODULE k = K32();
    auto snap = (FnSnap)Proc(k, oxorany("CreateToolhelp32Snapshot"));
    auto first = (FnFirst)Proc(k, oxorany("Process32FirstW"));
    auto next = (FnNext)Proc(k, oxorany("Process32NextW"));
    if (!snap || !first || !next) return false;
    HANDLE h = snap(TH32CS_SNAPPROCESS, 0);
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool hit = false;
    if (first(h, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, leaf) == 0) {
                hit = true;
                break;
            }
        } while (next(h, &pe));
    }
    CloseHandle(h);
    return hit;
}

inline bool ModulePresent(const wchar_t* leaf) {
    if (!leaf) return false;
    return GetModuleHandleW(leaf) != nullptr;
}

inline int ScoreHypervisorVendor() {
    int info[4] = {};
    __cpuid(info, 1);
    const bool hv = ((unsigned)info[2] & (1u << 31)) != 0;
    if (!hv) return 0;

    int ven[4] = {};
    __cpuid(ven, 0x40000000);
    char id[13] = {};
    memcpy(id + 0, &ven[1], 4);
    memcpy(id + 4, &ven[2], 4);
    memcpy(id + 8, &ven[3], 4);

    // Hyper-V / VBS em PC real - nao bloquear sozinho
    if (memcmp(id, "Microsoft Hv", 12) == 0)
        return 0;

    if (!memcmp(id, oxorany("VMwareVMware"), 12) ||
        !memcmp(id, oxorany("VBoxVBoxVBox"), 12) ||
        !memcmp(id, oxorany("KVMKVMKVM"), 9) ||
        !memcmp(id, oxorany("XenVMMXenVMM"), 12) ||
        !memcmp(id, oxorany("prl hyperv"), 10) ||
        !memcmp(id, oxorany("bhyve bhyve"), 12) ||
        !memcmp(id, oxorany("TCGTCGTCGTCG"), 12))
        return 3;
    // vendor desconhecido com bit HV - sinal fraco
    return 1;
}

inline int ScoreDrivers() {
    int s = 0;
    if (FileExistsSys(oxorany(L"VBoxGuest.sys"))) s += 3;
    if (FileExistsSys(oxorany(L"VBoxMouse.sys"))) s += 2;
    if (FileExistsSys(oxorany(L"VBoxSF.sys"))) s += 2;
    if (FileExistsSys(oxorany(L"vmmouse.sys"))) s += 3;
    if (FileExistsSys(oxorany(L"vmhgfs.sys"))) s += 2;
    if (FileExistsSys(oxorany(L"vmci.sys"))) s += 2;
    if (FileExistsSys(oxorany(L"vmxnet.sys"))) s += 2;
    if (FileExistsSys(oxorany(L"vioscsi.sys"))) s += 2;
    return s;
}

inline int ScoreRegistry() {
    int s = 0;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SYSTEM\\CurrentControlSet\\Services\\VBoxGuest"))) s += 3;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SYSTEM\\CurrentControlSet\\Services\\VBoxMouse"))) s += 2;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SYSTEM\\CurrentControlSet\\Services\\vmci"))) s += 2;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SYSTEM\\CurrentControlSet\\Services\\vmhgfs"))) s += 2;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SOFTWARE\\VMware, Inc.\\VMware Tools"))) s += 3;
    if (KeyExists(HKEY_LOCAL_MACHINE, oxorany(L"SOFTWARE\\Oracle\\VirtualBox Guest Additions"))) s += 3;
    return s;
}

inline int ScoreFirmware() {
    using Fn = UINT(WINAPI*)(DWORD, DWORD, PVOID, DWORD);
    auto fn = (Fn)Proc(K32(), oxorany("GetSystemFirmwareTable"));
    if (!fn) return 0;
    const DWORD sig = 'RSMB';
    const UINT need = fn(sig, 0, nullptr, 0);
    if (!need || need > 0x40000) return 0;
    BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need);
    if (!buf) return 0;
    const UINT got = fn(sig, 0, buf, need);
    int s = 0;
    if (got >= 8) {
        wchar_t wide[2048] = {};
        const UINT n = (got < 2000) ? got : 2000;
        for (UINT i = 0; i < n; ++i)
            wide[i] = (wchar_t)buf[i];
        // "virtual machine" sozinho e comum em Hyper-V/VBS - NAO pontuar
        if (ContainsI(wide, oxorany(L"vmware")) || ContainsI(wide, oxorany(L"virtualbox")) ||
            ContainsI(wide, oxorany(L"innotek")) || ContainsI(wide, oxorany(L"qemu")) ||
            ContainsI(wide, oxorany(L"bochs")) || ContainsI(wide, oxorany(L"xen")) ||
            ContainsI(wide, oxorany(L"kvm")) || ContainsI(wide, oxorany(L"parallels")))
            s = 3;
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return s;
}

inline int ScoreGuestTools() {
    int s = 0;
    if (ProcessLeaf(oxorany(L"vmtoolsd.exe"))) s += 3;
    if (ProcessLeaf(oxorany(L"VBoxService.exe"))) s += 3;
    if (ProcessLeaf(oxorany(L"VBoxTray.exe"))) s += 2;
    if (ProcessLeaf(oxorany(L"qemu-ga.exe"))) s += 3;
    if (ProcessLeaf(oxorany(L"prl_tools.exe"))) s += 3;
    return s;
}

inline int ScoreSandbox() {
    int s = 0;
    if (ModulePresent(oxorany(L"SbieDll.dll"))) s += 4;
    if (ModulePresent(oxorany(L"cmdvrt32.dll"))) s += 3;
    if (ModulePresent(oxorany(L"cuckoomon.dll"))) s += 4;
    if (Proc(Nt(), oxorany("wine_get_version"))) s += 4;
    return s;
}

inline bool PebDebugged() {
#ifdef _WIN64
    auto* peb = (BYTE*)__readgsqword(0x60);
    if (!peb) return false;
    if (peb[2]) return true; // BeingDebugged
    const DWORD ntglob = *(DWORD*)(peb + 0xBC);
    if (ntglob & 0x70) return true; // NtGlobalFlag heap debug
#else
    auto* peb = (BYTE*)__readfsdword(0x30);
    if (!peb) return false;
    if (peb[2]) return true;
#endif
    return false;
}

inline bool DebugPort() {
    return DebugPortPresent(true); // class 7 + object handle 0x1E
}

inline bool HardwareBreaks() {
    return HasHardwareBreakpoints();
}

inline bool RemoteDebugger() {
    return RemoteDebuggerPresent();
}

inline bool DebugFlags() {
    return DebugFlagsZero();
}

inline bool KernelDebugger() {
    return HasKernelDebugger();
}

inline bool CloseHandleTrick() {
    __try {
        CloseHandle((HANDLE)(LONG_PTR)0xDEADBEEF);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return true;
    }
    return false;
}

struct EnumWinCtx { bool hit; };

inline BOOL CALLBACK EnumDumpWnd(HWND h, LPARAM lp) {
    if (!IsWindowVisible(h)) return TRUE;
    wchar_t t[160] = {};
    GetWindowTextW(h, t, 160);
    if (!t[0]) return TRUE;
    LowerAscii(t);
    auto* ctx = (EnumWinCtx*)lp;
    auto has = [&](const wchar_t* n) { return wcsstr(t, n) != nullptr; };
    if (has(L"x64dbg") || has(L"x32dbg") || has(L"ollydbg") ||
        has(L"scylla") || has(L"ida ") || has(L"ida pro") ||
        has(L"windbg") || has(L"extreme dumper") || has(L"extremedumper") ||
        has(L"process hacker") || has(L"system informer") ||
        has(L"pe-sieve") || has(L"hollows hunter") || has(L"megadumper"))
        ctx->hit = true;
    return ctx->hit ? FALSE : TRUE;
}

inline bool DumpWindow() {
    EnumWinCtx ctx{};
    EnumWindows(EnumDumpWnd, (LPARAM)&ctx);
    return ctx.hit;
}

inline bool ToolProcess() {
    if (ProcessLeaf(oxorany(L"x64dbg.exe"))) return true;
    if (ProcessLeaf(oxorany(L"x32dbg.exe"))) return true;
    if (ProcessLeaf(oxorany(L"x96dbg.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ollydbg.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ida64.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ida.exe"))) return true;
    if (ProcessLeaf(oxorany(L"idaq64.exe"))) return true;
    if (ProcessLeaf(oxorany(L"windbg.exe"))) return true;
    if (ProcessLeaf(oxorany(L"scylla.exe"))) return true;
    if (ProcessLeaf(oxorany(L"scylla_x64.exe"))) return true;
    if (ProcessLeaf(oxorany(L"dnspy.exe"))) return true;
    if (ProcessLeaf(oxorany(L"cheatengine-x86_64.exe"))) return true;
    if (ProcessLeaf(oxorany(L"cheatengine.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ProcessHacker.exe"))) return true;
    if (ProcessLeaf(oxorany(L"SystemInformer.exe"))) return true;
    if (ProcessLeaf(oxorany(L"procexp64.exe"))) return true;
    if (ProcessLeaf(oxorany(L"procexp.exe"))) return true;
    if (ProcessLeaf(oxorany(L"x64netdumper.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ExtremeDumper.exe"))) return true;
    if (ProcessLeaf(oxorany(L"MegaDumper.exe"))) return true;
    if (ProcessLeaf(oxorany(L"pe-sieve.exe"))) return true;
    if (ProcessLeaf(oxorany(L"hollows_hunter.exe"))) return true;
    if (ProcessLeaf(oxorany(L"lordpe.exe"))) return true;
    if (ProcessLeaf(oxorany(L"ImportREC.exe"))) return true;
    return DumpWindow();
}

inline int VmScore() {
    int s = 0;
    s += ScoreHypervisorVendor();
    s += ScoreDrivers();
    s += ScoreRegistry();
    s += ScoreFirmware();
    s += ScoreGuestTools();
    s += ScoreSandbox();
    return s;
}

inline bool IsVirtualMachine() {
    // so guest tools / drivers / sandbox - Hyper-V nativo e BlueStacks host nao
    const int tools = ScoreGuestTools() + ScoreDrivers() + ScoreSandbox();
    if (tools >= 3) return true;
    if (ScoreHypervisorVendor() >= 3 && (ScoreRegistry() + ScoreFirmware()) >= 3)
        return true;
    return false;
}

inline bool IsBeingAnalyzed() {
    if (PebDebugged()) return true;
    if (DebugPort()) return true;
    if (DebugFlags()) return true;
    if (RemoteDebugger()) return true;
    if (HardwareBreaks()) return true;
    if (KernelDebugger()) return true;
    if (ToolProcess()) return true;
    return false;
}

} // namespace detail

inline bool HostileEnvironment() {
    return detail::IsVirtualMachine() || detail::IsBeingAnalyzed();
}

inline bool HostIsDiscordFamily() {
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, path, MAX_PATH) || !path[0])
        return false;
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/') base = p + 1;
    return _wcsicmp(base, oxorany(L"Discord.exe")) == 0 ||
           _wcsicmp(base, oxorany(L"DiscordPTB.exe")) == 0 ||
           _wcsicmp(base, oxorany(L"DiscordCanary.exe")) == 0 ||
           _wcsicmp(base, oxorany(L"DiscordDevelopment.exe")) == 0;
}

inline void HardenProcess() {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    HideThread(GetCurrentThread()); // ThreadHideFromDebugger
}

inline void SilentAbort() {
    if (HostIsDiscordFamily())
        return;
    ExitProcess(0);
}


inline void Guard() {
    HardenProcess();
    if (HostileEnvironment())
        SilentAbort();
}


inline DWORD WINAPI WatchProc(LPVOID) {
    for (;;) {
        Sleep(8000 + (GetTickCount() % 4000));
        if (HostileEnvironment())
            SilentAbort();
    }
}

inline void StartWatch() {
    static volatile LONG once = 0;
    if (InterlockedCompareExchange(&once, 1, 0) != 0)
        return;
    HANDLE th = CreateThread(nullptr, 0, WatchProc, nullptr, 0, nullptr);
    if (th) {
        SetThreadPriority(th, THREAD_PRIORITY_LOWEST);
        CloseHandle(th);
    }
}

struct Probe {
    bool peb = false;
    bool port = false;
    bool flags = false;
    bool remote = false;
    bool hwbp = false;
    bool kdbg = false;
    bool tools = false;
    bool sandbox = false;
    bool vm = false;
    bool close = false;
    int  vmScore = 0;
};

inline Probe RunProbe() {
    Probe p{};
    p.peb = detail::PebDebugged();
    p.port = detail::DebugPort();
    p.flags = detail::DebugFlags();
    p.remote = detail::RemoteDebugger();
    p.hwbp = detail::HardwareBreaks();
    p.kdbg = detail::KernelDebugger();
    p.tools = detail::ToolProcess();
    p.sandbox = detail::ScoreSandbox() > 0;
    p.vm = detail::IsVirtualMachine();
    p.close = detail::CloseHandleTrick();
    p.vmScore = detail::VmScore();
    return p;
}


#ifndef ABS_JUNK
#define ABS_JUNK() do { \
    volatile unsigned _j = (unsigned)__rdtsc(); \
    _j ^= _j << 7; _j *= 0x9E3779B9u; _j ^= _j >> 13; \
    (void)_j; \
} while (0)
#endif

#ifndef ABS_PROTECT_BEGIN
#define ABS_PROTECT_BEGIN() do { ABS_JUNK(); if (((unsigned)__rdtsc() & 0) == 1) { volatile int _z = 0; ++_z; } } while (0)
#define ABS_PROTECT_END()   do { ABS_JUNK(); } while (0)
#endif

namespace detail {

inline BYTE* ImageBase() {
#ifdef _WIN64
    auto* peb = (BYTE*)__readgsqword(0x60);
    if (!peb) return nullptr;
    return *(BYTE**)(peb + 0x10);
#else
    auto* peb = (BYTE*)__readfsdword(0x30);
    if (!peb) return nullptr;
    return *(BYTE**)(peb + 0x08);
#endif
}

inline uint32_t MixHash(const void* p, size_t n) {
    const BYTE* b = (const BYTE*)p;
    uint32_t h = 0xA5C31E77u;
    for (size_t i = 0; i < n; ++i) {
        h ^= b[i];
        h *= 0x01000193u;
        h = (h << 7) | (h >> 25);
    }
    return h;
}

inline bool NtHeadersOk(BYTE* base, IMAGE_NT_HEADERS** outNt) {
    if (!base) return false;
    auto* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew < 0x40 || dos->e_lfanew > 0x1000) return false;
    auto* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (outNt) *outNt = nt;
    return true;
}

} // namespace detail

inline bool ShieldHeaders() {
    BYTE* base = detail::ImageBase();
    if (!base) return false;
    DWORD old = 0;
    if (!VirtualProtect(base, 0x400, PAGE_READWRITE, &old))
        return false;

    base[0] = 0; base[1] = 0;
    if (base[0x3C] || base[0x3D]) {
        auto lf = *(DWORD*)(base + 0x3C);
        if (lf >= 0x40 && lf < 0x380) {
            base[lf + 0] = 0; base[lf + 1] = 0;
            base[lf + 2] = 0; base[lf + 3] = 0;
        }
    }
    DWORD tmp = 0;
    VirtualProtect(base, 0x400, PAGE_READONLY, &tmp);
    return true;
}

inline bool PatchDbgBreak() {
    HMODULE nt = detail::Nt();
    if (!nt) return false;
    auto* p = (BYTE*)GetProcAddress(nt, oxorany("DbgBreakPoint"));
    if (!p) return false;
    DWORD old = 0;
    if (!VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &old))
        return false;
    *p = 0xC3; 
    VirtualProtect(p, 1, old, &old);
    return true;
}

inline void HideCurrentThread() {
    HideThread(GetCurrentThread());
}

struct Seal {
    uint32_t hash = 0;
    BYTE*    text = nullptr;
    size_t   size = 0;
    bool     ready = false;
};

inline Seal& Slot() {
    static Seal s;
    return s;
}

inline bool SealIntegrity() {
    BYTE* base = detail::ImageBase();
    IMAGE_NT_HEADERS* nt = nullptr;
    if (!detail::NtHeadersOk(base, &nt))
        return false;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    BYTE* text = nullptr;
    size_t sz = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            text = base + sec[i].VirtualAddress;
            sz = sec[i].Misc.VirtualSize;
            if (sz > sec[i].SizeOfRawData && sec[i].SizeOfRawData)
                sz = sec[i].SizeOfRawData;
            break;
        }
    }
    if (!text || sz < 64)
        return false;
    if (text < base + 0x1000) {
        size_t skip = (size_t)(base + 0x1000 - text);
        if (skip >= sz) return false;
        text += skip;
        sz -= skip;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(text, &mbi, sizeof(mbi)) || !mbi.RegionSize)
        return false;
    const BYTE* end = (const BYTE*)mbi.BaseAddress + mbi.RegionSize;
    if (text >= end) return false;
    size_t room = (size_t)(end - text);
    if (sz > room) sz = room;
    if (sz > 256) sz = 256;
    if (sz < 32) return false;
    uint8_t tmp[256] = {};
    __try {
        memcpy(tmp, text, sz);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    auto& s = Slot();
    s.text = text;
    s.size = sz;
    s.hash = detail::MixHash(tmp, sz);
    s.ready = true;
    return true;
}

__declspec(noinline) inline bool CheckIntegrity() {
    auto& s = Slot();
    if (!s.ready || !s.text || !s.size) return true;
    uint8_t tmp[256] = {};
    size_t n = s.size;
    if (n > sizeof(tmp)) n = sizeof(tmp);
    __try {
        memcpy(tmp, s.text, n);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return detail::MixHash(tmp, n) == s.hash;
}

inline void Arm() {
    ABS_PROTECT_BEGIN();
    HideCurrentThread();
    PatchDbgBreak();
    SealIntegrity();
    ShieldHeaders();
    ABS_PROTECT_END();
}

inline bool Tampered() {
    return !CheckIntegrity();
}

#pragma section(".abs1", read, write)
__declspec(allocate(".abs1")) inline volatile uint8_t g_stampHole[16] = {
    'A', 'B', 'S', 'S', 'T', 'A', 'M', 'P',
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
};

inline uint32_t Rotl32(uint32_t x, int r) {
    return (x << r) | (x >> (32 - r));
}

inline uint32_t Mix32(uint32_t a, uint32_t b) {
    a ^= b + 0x9E3779B9u + (a << 6) + (a >> 2);
    a *= 0x01000193u;
    return Rotl32(a, 13);
}

inline uint32_t HashBytes(const BYTE* p, size_t n) {
    return detail::MixHash(p, n);
}

inline uint32_t HashTextImage(BYTE* base) {
    IMAGE_NT_HEADERS* nt = nullptr;
    if (!detail::NtHeadersOk(base, &nt))
        return 0;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    uint32_t h = 0xA5C31E77u;
    const BYTE* hole = (const BYTE*)g_stampHole;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
            continue;
        BYTE* p = base + sec[i].VirtualAddress;
        size_t sz = sec[i].Misc.VirtualSize;
        if (sec[i].SizeOfRawData && sz > sec[i].SizeOfRawData)
            sz = sec[i].SizeOfRawData;
        if (sz > 0x80000) sz = 0x80000;
        __try {
            for (size_t o = 0; o < sz; ++o) {
                if (p + o >= hole && p + o < hole + 16)
                    continue;
                h ^= p[o];
                h *= 0x01000193u;
                h = Rotl32(h, 7);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return 0;
        }
        break;
    }
    return h;
}

inline uint32_t StampedHash() {
    uint32_t v = 0;
    memcpy(&v, (const void*)(g_stampHole + 8), 4);
    return v;
}

inline bool StampPlaced() {
    return g_stampHole[0] == 'A' && g_stampHole[1] == 'B' &&
           g_stampHole[2] == 'S' && StampedHash() != 0 &&
           StampedHash() != 0x44332211u;
}


inline uint32_t HashOwnFileText() {
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(nullptr, path, MAX_PATH))
        return 0;
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE)
        return 0;
    const DWORD sz = GetFileSize(hf, nullptr);
    if (sz < 0x400 || sz > 64u * 1024u * 1024u) {
        CloseHandle(hf);
        return 0;
    }
    BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, sz);
    if (!buf) {
        CloseHandle(hf);
        return 0;
    }
    DWORD rd = 0;
    const BOOL ok = ReadFile(hf, buf, sz, &rd, nullptr);
    CloseHandle(hf);
    uint32_t h = 0;
    if (ok && rd == sz && buf[0] == 'M') {
        auto e = *(DWORD*)(buf + 0x3C);
        if (e > 0x40 && e + 0x100 < sz) {
            auto num = *(WORD*)(buf + e + 6);
            auto opt = *(WORD*)(buf + e + 20);
            DWORD sec = e + 24 + opt;
            for (WORD i = 0; i < num; ++i) {
                DWORD o = sec + (DWORD)i * 40u;
                if (o + 40 > sz) break;
                DWORD chr = *(DWORD*)(buf + o + 36);
                if (!(chr & 0x20000000))
                    continue;
                DWORD vsz = *(DWORD*)(buf + o + 8);
                DWORD rsz = *(DWORD*)(buf + o + 16);
                DWORD raw = *(DWORD*)(buf + o + 20);
                DWORD n = vsz < rsz ? vsz : rsz;
                if (n > 0x80000) n = 0x80000;
                if (raw + n <= sz && n >= 64)
                    h = HashBytes(buf + raw, n);
                break;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return h;
}

inline bool VerifyStamp(uint32_t* liveOut = nullptr) {
    const uint32_t live = HashOwnFileText();
    if (liveOut) *liveOut = live;
    if (!StampPlaced() || !live)
        return false;
    return live == StampedHash();
}


inline uint32_t FoldDirty(const Probe& p) {
    uint32_t d = 0;
    d |= (uint32_t)p.peb << 0;
    d |= (uint32_t)p.port << 1;
    d |= (uint32_t)p.flags << 2;
    d |= (uint32_t)p.remote << 3;
    d |= (uint32_t)p.hwbp << 4;
    d |= (uint32_t)p.kdbg << 5;
    d |= (uint32_t)p.tools << 6;
    return d;
}

// Prefixo so abre com chave certa (live==stamp e dirty==0).
inline void UnlockPrefix(char out[8], uint32_t live, uint32_t stamp, uint32_t dirty) {
    const uint32_t k = Mix32(Mix32(0xC0DEC0DEu, live), stamp ^ (dirty * 0x45D9F3Bu));
    // cipher de "ABS-OK-" com k0 = Mix32(0xC0DEC0DE, stamp) quando dirty=0 e live==stamp
    const uint32_t k0 = Mix32(Mix32(0xC0DEC0DEu, stamp), stamp);
    unsigned char ciph[7] = { 0, 0, 0, 0, 0, 0, 0 };
    const char* plain = "ABS-OK-";
    for (int i = 0; i < 7; ++i)
        ciph[i] = (unsigned char)(plain[i] ^ (unsigned char)(k0 >> ((i & 3) * 8)) ^ (unsigned char)(i * 17));
    for (int i = 0; i < 7; ++i)
        out[i] = (char)(ciph[i] ^ (unsigned char)(k >> ((i & 3) * 8)) ^ (unsigned char)(i * 17));
    out[7] = 0;
}

inline uint32_t ProofToken(uint32_t live, uint32_t stamp, uint32_t dirty) {
    uint32_t t = 0x51EDFACEu;
    t = Mix32(t, live);
    t = Mix32(t, stamp);
    t = Mix32(t, ~dirty);
    t ^= GetTickCount();
    return t;
}

inline uint32_t CredExpect() {
    uint32_t x = 0xA11CED00u;
    for (uint32_t i = 1; i <= 4; ++i)
        x = Mix32(x, i + 0x30u);
    return x;
}

inline uint32_t CredFold(const char* s, size_t n) {
    uint32_t x = 0xA11CED00u;
    for (size_t i = 0; i < n; ++i)
        x = Mix32(x, (uint32_t)(unsigned char)s[i]);
    return x;
}

inline uint32_t CredOkMark() {
    return Mix32(0xC0DEFEED, CredExpect());
}

inline void UnlockPrefixEx(char out[8], uint32_t live, uint32_t stamp, uint32_t dirty, uint32_t cred) {
    const uint32_t extra = dirty | (cred ^ CredOkMark());
    UnlockPrefix(out, live, stamp, extra);
}

inline uint32_t ProofTokenEx(uint32_t live, uint32_t stamp, uint32_t dirty, uint32_t cred) {
    uint32_t t = ProofToken(live, stamp, dirty);
    t = Mix32(t, cred);
    t = Mix32(t, CredOkMark());
    return t;
}

} 
