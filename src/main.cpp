// ============================================================================
// overflow_logger v1.5
// Client-side CS2 packet capture logger for diagnosing the live MM "Overflow
// error." (NETWORK_DISCONNECT_OVERFLOW reason 5) mass-kick exploit.
//
// Hooks engine2.dll:
//   - CNetworkGameClient::Disconnect  (sub_18007FBC0)
//   - NetMessage Dispatcher           (sub_18004DFD0)
//   - bf_read overflow callback       (sub_1801FCBD0)
//
// Calls (not hook) engine2.dll:
//   - Disconnect reason name resolver (sub_180234140)
//
// Output (under C:\cs2_overflow_log\session-<utc>-pid<N>\):
//   - summary.txt           — human-readable digest, regenerated each disconnect
//   - session.log           — init events + per-disconnect markers (NDJSON)
//   - anomalies.ndjson      — novel/rare msgs + bitbuf_err events (with stack
//                             backtrace, ring-snapshot, bf_read heuristic dump)
//   - disconnect-*.ndjson   — per-disconnect ring dump (last ~8s of msgs + stats)
//
// This file is the DLL entry point and initialization only — InitThread
// pattern-scans engine2.dll, installs the three hooks, then exits. All capture
// work happens in hooks.cpp. Splits:
//   util.h/.cpp     — low-level helpers (SafeRead, NowMicros, FindPattern, etc.)
//   state.h/.cpp    — globals + ring buffer + per-type stats + reason resolver
//   output.h/.cpp   — JSON helpers + summary.txt writer
//   hooks.h/.cpp    — the three hook detours + FlushDisconnect
// ============================================================================

#include "util.h"
#include "state.h"
#include "output.h"
#include "hooks.h"
#include "minhook.h"

#include <windows.h>
#include <cstdio>

static char g_anom_path[MAX_PATH] = {};   // file-local, only used here
static char g_sess_path[MAX_PATH] = {};

// ============================================================================
// Init thread — runs once, detached from DllMain so the loader doesn't block
// ============================================================================
static DWORD WINAPI InitThread(LPVOID)
{
    QueryPerformanceFrequency(&g_qpcFreq);
    QueryPerformanceCounter(&g_qpcStart);
    InitializeCriticalSection(&g_flushCs);
    InitializeCriticalSection(&g_anomCs);

    // Create session directory: C:\cs2_overflow_log\session-<utc>-<pid>
    GetLocalTime(&g_sessStart);
    CreateDirectoryA(cfg::kOutputDirRoot, nullptr);
    _snprintf_s(g_session_dir, sizeof(g_session_dir), _TRUNCATE,
        "%s\\session-%04d%02d%02d-%02d%02d%02d-pid%lu",
        cfg::kOutputDirRoot, g_sessStart.wYear, g_sessStart.wMonth, g_sessStart.wDay,
        g_sessStart.wHour, g_sessStart.wMinute, g_sessStart.wSecond,
        (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(g_session_dir, nullptr);

    _snprintf_s(g_anom_path, sizeof(g_anom_path), _TRUNCATE, "%s\\anomalies.ndjson", g_session_dir);
    _snprintf_s(g_sess_path, sizeof(g_sess_path), _TRUNCATE, "%s\\session.log",      g_session_dir);
    fopen_s(&g_anom_fp, g_anom_path, "w");
    fopen_s(&g_sess_fp, g_sess_path, "w");

    WriteSessionEvent("overflow_logger %s attached pid=%lu", cfg::kBuildVersion,
        (unsigned long)GetCurrentProcessId());

    // Wait for engine2.dll (up to ~60s)
    void* engine2 = nullptr;
    for (int i = 0; i < 600; ++i) {
        engine2 = GetModuleBase(L"engine2.dll");
        if (engine2) break;
        Sleep(100);
    }
    if (!engine2) {
        WriteSessionEvent("FATAL: engine2.dll not loaded after 60s");
        return 1;
    }
    g_engine2Base = (std::uintptr_t)engine2;
    g_engine2End  = ModuleEnd(engine2);
    WriteSessionEvent("engine2.dll base=%p end=0x%llx", engine2, (unsigned long long)g_engine2End);

    // client.dll may not be loaded yet at this point but will be by the time we
    // see netmessages; grab it now if available.
    HMODULE clientMod = GetModuleHandleW(L"client.dll");
    if (clientMod) {
        g_clientBase = (std::uintptr_t)clientMod;
        g_clientEnd  = ModuleEnd(clientMod);
        WriteSessionEvent("client.dll base=%p end=0x%llx", clientMod, (unsigned long long)g_clientEnd);
    } else {
        WriteSessionEvent("client.dll not yet loaded — vtable size calls limited to engine2 range");
    }

    if (MH_Initialize() != MH_OK) {
        WriteSessionEvent("FATAL: MH_Initialize failed");
        return 1;
    }

    // Pattern scan + hook each target
    struct HookSpec {
        const char* name;
        const char* pattern;
        void*       detour;
        void**      original;
    };
    HookSpec hooks[] = {
        // sub_18007FBC0 — CNetworkGameClient::Disconnect
        {
            "Disconnect",
            "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 41 56 41 57 48 83 EC 20 45 33 FF 49 8B E8 44 89 7C 24 40 44 8B F2 48 8B F9",
            (void*)&hk_Disconnect,
            (void**)&o_Disconnect,
        },
        // sub_18004DFD0 — NetMessage Dispatcher
        {
            "NetDispatch",
            "40 53 56 41 54 41 57 48 83 EC 38 4D 8B F9 4D 8B E0 48 8B F2 48 8B D9 4D 85 C9 0F 84 8E 03 00 00",
            (void*)&hk_NetDispatch,
            (void**)&o_NetDispatch,
        },
        // sub_1801FCBD0 — bf_read overflow callback
        {
            "BitbufErr",
            "48 89 5C 24 18 48 89 74 24 20 57 48 83 EC 20 65 48 8B 04 25 58 00 00 00 48 8D 1D ? ? ? ? 48 85 D2 48 63 F9 B9 68 00 00 00",
            (void*)&hk_BitbufErr,
            (void**)&o_BitbufErr,
        },
    };

    int hook_idx = 0;
    for (auto& h : hooks) {
        std::uint8_t* addr = FindPattern(engine2, h.pattern);
        if (!addr) {
            WriteSessionEvent("PATTERN MISS: %s", h.name);
            ++hook_idx;
            continue;
        }
        WriteSessionEvent("%s found @ %p (rva 0x%llx)", h.name, addr,
            (unsigned long long)((std::uintptr_t)addr - g_engine2Base));
        if (MH_CreateHook(addr, h.detour, h.original) != MH_OK) {
            WriteSessionEvent("MH_CreateHook FAILED for %s", h.name);
            ++hook_idx;
            continue;
        }
        if (MH_EnableHook(addr) != MH_OK) {
            WriteSessionEvent("MH_EnableHook FAILED for %s", h.name);
            ++hook_idx;
            continue;
        }
        WriteSessionEvent("%s hooked OK", h.name);
        g_hookOk[hook_idx] = true;
        ++hook_idx;
    }

    // Locate sub_180234140 (ReasonName resolver) — CALL ONLY, not hook
    std::uint8_t* reasonNameFn = FindPattern(engine2,
        "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 60 48 63 EA 49 8B D8 48 8B F9 81 FD A4 00 00 00 77 64");
    if (reasonNameFn) {
        s_ReasonName = (fnReasonName_t)reasonNameFn;
        g_reasonResolverOk = true;
        WriteSessionEvent("ReasonNameResolver @ %p (rva 0x%llx)",
            reasonNameFn, (unsigned long long)((std::uintptr_t)reasonNameFn - g_engine2Base));
    } else {
        WriteSessionEvent("ReasonNameResolver pattern NOT FOUND — disconnect reasons will log as integers only");
    }

    g_initialized = true;
    WriteSessionEvent("overflow_logger ready (msg ring=%zu cap, anomaly cap=%zu)",
        cfg::kRingMessages, cfg::kMaxAnomalyEntries);

    // Write initial summary so testers can see "I'm running" immediately
    WriteSummary(/*session_ended=*/false);

    // Loud failure path: any primary hook miss = a MessageBox so the tester
    // knows the logger is dormant before they waste a match on it.
    if (!g_hookOk[0] || !g_hookOk[1] || !g_hookOk[2]) {
        char msg[768];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "overflow_logger %s could not install one or more hooks:\n\n"
            "  Disconnect:  %s\n"
            "  NetDispatch: %s\n"
            "  BitbufErr:   %s\n\n"
            "This usually means CS2 has been updated and the patterns need to be refreshed.\n"
            "The logger will keep running but capture will be INCOMPLETE.\n\n"
            "Please notify the developer and include this session folder:\n%s",
            cfg::kBuildVersion,
            g_hookOk[0] ? "OK" : "MISS (no kick capture)",
            g_hookOk[1] ? "OK" : "MISS (no per-message capture)",
            g_hookOk[2] ? "OK" : "MISS (no overflow detection)",
            g_session_dir);
        MessageBoxA(NULL, msg, "overflow_logger - HOOKS FAILED",
            MB_ICONWARNING | MB_OK | MB_SETFOREGROUND);
    } else {
        char msg[512];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "overflow_logger %s attached successfully.\n\n"
            "All 3 hooks installed. Logging to:\n%s\n\n"
            "Play a match normally. If you get \"Overflow error.\" kick,\n"
            "open summary.txt in the session folder and follow its instructions.",
            cfg::kBuildVersion, g_session_dir);
        MessageBoxA(NULL, msg, "overflow_logger - ready",
            MB_ICONINFORMATION | MB_OK | MB_SETFOREGROUND);
    }
    return 0;
}

// ============================================================================
// DllMain
// ============================================================================
BOOL APIENTRY DllMain(HINSTANCE hInst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    } else if (reason == DLL_PROCESS_DETACH) {
        // Log DETACH first thing so we can prove from future captures whether
        // this codepath ever ran. Many games quit via TerminateProcess which
        // skips DLL detach callbacks entirely; in that case summary.txt's
        // "ended" timestamp comes from the reason=59 EXITING disconnect path.
        WriteSessionEvent("DllMain DLL_PROCESS_DETACH fired");
        if (g_initialized) {
            MH_DisableHook(MH_ALL_HOOKS);
            MH_Uninitialize();
            WriteSummary(/*session_ended=*/true);
        }
        if (g_anom_fp) { fclose(g_anom_fp); g_anom_fp = nullptr; }
        if (g_sess_fp) { fclose(g_sess_fp); g_sess_fp = nullptr; }
    }
    return TRUE;
}
