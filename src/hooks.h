// hooks.h — hook detour signatures + the trampoline-pointer storage that
// MinHook fills in. Also exposes FlushDisconnect for the EXITING-as-end
// special-case in DllMain and TryGetPbSize as a no-op stub (see note in
// hooks.cpp for why it's permanently disabled).
#pragma once

#include "util.h"

// ============================================================================
// Function-pointer types for the three game functions we hook
// ============================================================================
typedef __int64 (__fastcall* fnDisconnect_t)(void* thisPtr, unsigned int reason, __int64 extra);
typedef char    (__fastcall* fnNetDispatch_t)(void* a1, void* msgMeta, void* a3, void** msgPB);
typedef void    (__fastcall* fnBitbufErr_t)(int err_type, const char* ctx);

// Originals — populated by MH_CreateHook
extern fnDisconnect_t  o_Disconnect;
extern fnNetDispatch_t o_NetDispatch;
extern fnBitbufErr_t   o_BitbufErr;

// Hook detours
__int64 __fastcall hk_Disconnect(void* thisPtr, unsigned int reason, __int64 extra);
char    __fastcall hk_NetDispatch(void* a1, void* msgMeta, void* a3, void** msgPB);
void    __fastcall hk_BitbufErr(int err_type, const char* ctx);

// Flush ring + write per-disconnect dump file + refresh summary.txt.
// Called from hk_Disconnect; exposed because nothing else uses it.
void FlushDisconnect(unsigned int reason, void* caller_ra);

// Vtable-based PB-size detection is permanently disabled — see hooks.cpp.
// Stub returns 0 so callers can treat it as "size unknown."
std::uint32_t TryGetPbSize(void* msgPB);
