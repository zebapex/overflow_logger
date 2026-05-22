// util.h — config constants, module bounds, low-level memory + pattern helpers.
// No game state, no game-engine knowledge. Anything in this header can be used
// by any other translation unit without creating dependency cycles.
#pragma once

#include <windows.h>
#include <cstdint>

// ============================================================================
// Config
// ============================================================================
namespace cfg {
    constexpr const char* kBuildVersion    = "v1.5";
    constexpr size_t   kRingMessages       = 512;
    constexpr size_t   kPreviewBytes       = 1024;   // bumped 256→1024 in v1.5
    constexpr uint32_t kMaxTypeId          = 4096;
    constexpr uint32_t kSizeAbsThresh      = 1024;   // any msg > 1KB is suspicious
    constexpr double   kSigmaThresh        = 4.0;
    constexpr uint64_t kRareCountThresh    = 5;
    constexpr size_t   kMaxAnomalyEntries  = 4096;
    constexpr size_t   kBacktraceFrames    = 16;     // for hk_BitbufErr stack walk
    constexpr size_t   kBitbufRecentMsgs   = 10;     // ring snapshot in bitbuf_err
    constexpr size_t   kBfReadScanBytes    = 256;    // stack window scanned for bf_read candidate
    constexpr size_t   kBfReadDumpBytes    = 1024;   // bytes dumped from candidate's m_pData
    constexpr const char* kOutputDirRoot   = "C:\\cs2_overflow_log";
}

// ============================================================================
// Anomaly flag bits
// (burst was removed in v1.1 — too noisy on normal high-frequency traffic)
// ============================================================================
namespace anom {
    constexpr uint32_t kNovel      = 1u << 0;
    constexpr uint32_t kRare       = 1u << 1;
    constexpr uint32_t kSizeOutlr  = 1u << 2;
    constexpr uint32_t kBadVarint  = 1u << 3;
}

// ============================================================================
// Module bounds — set in InitThread once engine2/client.dll are loaded
// ============================================================================
extern std::uintptr_t g_engine2Base;
extern std::uintptr_t g_engine2End;
extern std::uintptr_t g_clientBase;
extern std::uintptr_t g_clientEnd;

// True iff p lies inside engine2.dll or client.dll executable image
bool VtableInModule(std::uintptr_t p);
// base + SizeOfImage; returns 0 on null
std::uintptr_t ModuleEnd(void* base);
// GetModuleHandleW wrapper that returns void*
void* GetModuleBase(const wchar_t* name);

// ============================================================================
// Time
// ============================================================================
extern LARGE_INTEGER g_qpcFreq;
extern LARGE_INTEGER g_qpcStart;
std::uint64_t NowMicros();

// ============================================================================
// Safe memory reads. Both use VirtualQuery first to clip at page boundaries,
// avoiding noisy first-chance access violations on small allocations.
// ============================================================================
size_t ReadableBytesAt(const void* p, size_t want);
bool   SafeRead(const void* p, void* out, size_t n);
size_t SafeReadBytes(const void* p, std::uint8_t* out, size_t cap);

// ============================================================================
// IDA-style pattern scan ("48 8B ?? 89" with ?/?? as wildcards)
// ============================================================================
std::uint8_t* FindPattern(void* moduleBase, const char* pattern);
