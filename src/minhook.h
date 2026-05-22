#pragma once
// Minimal MinHook declarations (functions in libMinHook.x64.lib)
extern "C" {
    typedef enum { MH_OK = 0 } MH_STATUS;
    MH_STATUS MH_Initialize(void);
    MH_STATUS MH_Uninitialize(void);
    MH_STATUS MH_CreateHook(void* pTarget, void* pDetour, void** ppOriginal);
    MH_STATUS MH_EnableHook(void* pTarget);
    MH_STATUS MH_DisableHook(void* pTarget);
    #define MH_ALL_HOOKS ((void*)(~0ULL))
}
