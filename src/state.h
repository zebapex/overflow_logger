// state.h — global program state. Owns the message ring buffer, per-type
// stats, disconnect history, session lifecycle flags, and the reason-name
// resolver glue. The pure data structures are defined here; their globals
// and the operations on them are defined in state.cpp.
#pragma once

#include "util.h"
#include <cstdio>
#include <atomic>

// ============================================================================
// Ring buffer entry. Allocated as a global array; producers stamp ts/seq/etc.
// without locking (single producer per slot via atomic head fetch-add).
// ============================================================================
struct MsgEntry {
    std::uint64_t ts_us;
    std::uint64_t seq;
    std::uint32_t type_id;
    std::uint32_t preview_len;
    std::uint32_t pb_size;          // size from PB->vtable[4] (0 if unavailable)
    std::uint32_t flags;            // anomaly bits at time of capture
    void*    pb_ptr;
    void*    caller_ra;
    std::uint8_t preview[cfg::kPreviewBytes];
};

// Per-type running stats via Welford's algorithm
struct TypeStats {
    std::uint64_t count;
    double        mean;
    double        m2;             // sum of squared deviations
    std::uint32_t max_size;
    std::uint64_t first_seen_seq;
    std::uint64_t last_seen_us;
};

// Disconnect history (capped, just for summary.txt; full data lives in the
// per-disconnect dump files).
struct DiscRecord {
    std::uint64_t ts_us;
    unsigned int  reason;
    char reason_name[96];
    char dump_filename[160];
};

// ============================================================================
// Global state
// ============================================================================
extern char  g_session_dir[MAX_PATH];
extern FILE* g_anom_fp;
extern FILE* g_sess_fp;
extern std::atomic<std::uint64_t> g_msg_seq;
extern std::atomic<std::uint64_t> g_anom_count;
extern std::atomic<std::uint64_t> g_disc_dump_count;
extern std::atomic<std::uint64_t> g_bitbufErrCount;
extern std::atomic<std::uint64_t> g_reason5Count;
extern std::atomic<std::uint64_t> g_novelCount;
extern std::atomic<std::uint64_t> g_rareCount;
extern CRITICAL_SECTION g_flushCs;
extern CRITICAL_SECTION g_anomCs;

// Hook status — tracked so summary.txt and pattern-miss MessageBox can report
// per-hook OK/MISS. Indices: 0=Disconnect, 1=NetDispatch, 2=BitbufErr.
extern bool g_hookOk[3];
extern bool g_reasonResolverOk;

// Session lifecycle metadata for summary.txt
extern SYSTEMTIME g_sessStart;
extern bool g_initialized;

// Disconnect history table (capped at 32)
extern DiscRecord g_discList[32];
extern std::atomic<size_t> g_discCount;

// Ring buffer + monotonic write index
extern MsgEntry g_msgRing[cfg::kRingMessages];
extern std::atomic<std::uint64_t> g_ringHead;

// Per-type stats array (indexed by type_id)
extern TypeStats g_typeStats[cfg::kMaxTypeId];

// ============================================================================
// State operations
// ============================================================================

// Get the next ring slot. Atomic increment — concurrent producers are OK.
MsgEntry* RingNext();
// Snapshot ring contents (oldest first). Returns count written.
size_t    RingSnapshot(MsgEntry* out, size_t out_cap);

// Per-type stats update (Welford)
void StatsObserve(std::uint32_t type_id, std::uint32_t size,
                  std::uint64_t now_us, std::uint64_t seq);

// Anomaly classification — returns bitmask of anom::k* flags
std::uint32_t ClassifyAnomalies(std::uint32_t type_id, std::uint32_t size,
                                const std::uint8_t* preview, size_t preview_len);

// Look up a known human-readable name for a msgType, or "?" if unknown
const char* MsgTypeName(std::uint32_t id);

// ============================================================================
// Disconnect reason name resolver (calls engine2 sub_180234140)
// ============================================================================
typedef void* (__fastcall* fnReasonName_t)(void* outUtlString,
                                           unsigned int reason,
                                           const char* extra);
extern fnReasonName_t s_ReasonName;

// Format the reason as e.g. "NETWORK_DISCONNECT_OVERFLOW", or fallback to
// "NETWORK_DISCONNECT_<n>" if the engine resolver isn't available.
void ResolveReason(unsigned int reason, char* out, size_t cap);

// Sanitize text for use in a filename (alnum + _ - . only; others → _)
void SlugForFilename(const char* in, char* out, size_t cap);
