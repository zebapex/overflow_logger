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
// All hot-path capture is in-memory ring buffers. Disk I/O only on:
//   - Heuristic-flagged messages → anomalies.ndjson
//   - Bitbuf overflow (extended capture: backtrace + ring + bf_read) → anomalies
//   - Disconnect → disconnect-*.ndjson + summary.txt refresh
//   - Init/shutdown markers → session.log
// ============================================================================

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <intrin.h>
#include <math.h>
#include <atomic>
#include "minhook.h"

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
// Globals
// ============================================================================
static char  g_session_dir[MAX_PATH] = {};
static char  g_anom_path[MAX_PATH] = {};
static char  g_sess_path[MAX_PATH] = {};
static FILE* g_anom_fp = nullptr;
static FILE* g_sess_fp = nullptr;
static LARGE_INTEGER g_qpcFreq = {};
static LARGE_INTEGER g_qpcStart = {};
static std::atomic<uint64_t> g_msg_seq{0};
static std::atomic<uint64_t> g_anom_count{0};
static std::atomic<uint64_t> g_disc_dump_count{0};
static std::uintptr_t g_engine2Base = 0;
static std::uintptr_t g_engine2End  = 0;
static std::uintptr_t g_clientBase  = 0;
static std::uintptr_t g_clientEnd   = 0;
static bool g_initialized = false;
static CRITICAL_SECTION g_flushCs;
static CRITICAL_SECTION g_anomCs;

// Hook status — tracked so summary.txt and pattern-miss MessageBox can report
// per-hook OK/MISS. Indices: 0=Disconnect, 1=NetDispatch, 2=BitbufErr.
static bool g_hookOk[3] = {};
static bool g_reasonResolverOk = false;

// Disconnect history (capped, just for summary.txt; full data lives in the
// per-disconnect dump files). Accessed under g_flushCs.
struct DiscRecord {
    uint64_t ts_us;
    unsigned int reason;
    char reason_name[96];
    char dump_filename[160];
};
static DiscRecord g_discList[32] = {};
static std::atomic<size_t> g_discCount{0};

// Session lifecycle metadata for summary
static SYSTEMTIME g_sessStart = {};
static std::atomic<uint64_t> g_bitbufErrCount{0};
static std::atomic<uint64_t> g_reason5Count{0};
static std::atomic<uint64_t> g_novelCount{0};
static std::atomic<uint64_t> g_rareCount{0};

// True iff p lies inside engine2.dll or client.dll executable image (rough
// sanity check before calling a vtable on attacker-supplied data).
static bool VtableInModule(uintptr_t p)
{
    if (p >= g_engine2Base && p < g_engine2End) return true;
    if (p >= g_clientBase  && p < g_clientEnd)  return true;
    return false;
}

// Compute end of a module's image (base + SizeOfImage).
static uintptr_t ModuleEnd(void* base)
{
    if (!base) return 0;
    auto b = (uint8_t*)base;
    auto dos = (IMAGE_DOS_HEADER*)b;
    auto nt  = (IMAGE_NT_HEADERS*)(b + dos->e_lfanew);
    return (uintptr_t)b + nt->OptionalHeader.SizeOfImage;
}

// ============================================================================
// Hot-path helpers
// ============================================================================
static uint64_t NowMicros()
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart - g_qpcStart.QuadPart) * 1000000ULL / g_qpcFreq.QuadPart);
}

// Compute how many readable bytes are available from p without crossing into
// an unmapped or non-readable region. Uses VirtualQuery so it never raises
// an exception (vs. trying-and-catching-AV, which generates noisy first-chance
// exceptions visible in IDA on every small allocation we read past).
//
// Walks contiguous committed-readable pages so we can read a 1KB preview that
// spans page boundaries within the same allocation.
static size_t ReadableBytesAt(const void* p, size_t want)
{
    if (!p || want == 0) return 0;
    uintptr_t addr = (uintptr_t)p;
    size_t available = 0;
    while (available < want) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((const void*)addr, &mbi, sizeof(mbi)) == 0) break;
        if (mbi.State != MEM_COMMIT) break;
        DWORD prot = mbi.Protect & 0xFF;
        bool readable = (prot == PAGE_READONLY) || (prot == PAGE_READWRITE)
                     || (prot == PAGE_EXECUTE_READ) || (prot == PAGE_EXECUTE_READWRITE)
                     || (prot == PAGE_WRITECOPY) || (prot == PAGE_EXECUTE_WRITECOPY);
        if (!readable) break;
        uintptr_t region_end = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        size_t from_here = (size_t)(region_end - addr);
        available += from_here;
        addr += from_here;
    }
    return available < want ? available : want;
}

static bool SafeRead(const void* p, void* out, size_t n)
{
    if (!p || !out || n == 0) return false;
    if (ReadableBytesAt(p, n) < n) return false;
    __try {
        memcpy(out, p, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static size_t SafeReadBytes(const void* p, uint8_t* out, size_t cap)
{
    if (!p || !out || cap == 0) return 0;
    size_t available = ReadableBytesAt(p, cap);
    if (available == 0) return 0;
    __try {
        memcpy(out, p, available);
        return available;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// ============================================================================
// Static msgType -> name table
// IDs below 32 are typically NET_* (engine-level), 32-63 are CLC_* (client-to-
// server, only seen outgoing — we may still observe them in dispatch ctx),
// >=64 are SVC_* (server-to-client, our primary interest).
// Names confirmed from in-binary log strings + proto descriptors. Unknown IDs
// log as "?" which is itself a strong signal.
// ============================================================================
// NET_Messages (0-15), SVC_Messages (40+), CLC_Messages (32-39),
// plus higher IDs are USER MESSAGE subtypes that the dispatcher fans out
// individually (EBaseUserMessages / ECsgoUserMessages). Names verified
// from in-binary log strings + CSGO/CS2 proto descriptors. Unknown IDs
// log as "?" which is itself a strong novelty signal.
struct TypeName { uint32_t id; const char* name; };
static const TypeName kTypeNames[] = {
    // NET_*
    {   0, "net_NOP" },
    {   1, "net_Disconnect_Legacy" },
    {   3, "net_StringCmd" },
    {   4, "net_SetConVar" },
    {   5, "net_SignonState" },
    {   6, "net_Tick" },
    {   7, "net_SpawnGroup_Load" },
    {   8, "net_SpawnGroup_ManifestUpdate" },
    {   9, "net_SpawnGroup_SetCreationTick" },
    {  10, "net_SpawnGroup_Unload" },
    {  11, "net_SpawnGroup_LoadCompleted" },
    {  12, "net_DebugOverlay" },
    // SVC_* (server-to-client) — IDs verified from in-binary strings
    {  40, "svc_ServerInfo" },
    {  41, "svc_FlattenedSerializer" },
    {  42, "svc_ClassInfo" },
    {  43, "svc_SetPause" },
    {  44, "svc_CreateStringTable" },
    {  45, "svc_UpdateStringTable" },
    {  46, "svc_VoiceInit" },
    {  47, "svc_VoiceData" },
    {  48, "svc_Print" },
    {  49, "svc_Sounds" },
    {  50, "svc_SetView" },
    {  51, "svc_ClearAllStringTables" },
    {  52, "svc_CmdKeyValues" },
    {  53, "svc_BSPDecal" },
    {  54, "svc_SplitScreen" },
    {  55, "svc_PacketEntities" },
    {  56, "svc_Prefetch" },
    {  57, "svc_Menu" },
    {  58, "svc_GetCvarValue" },
    {  59, "svc_PaintmapData" },
    {  60, "svc_PacketReliable" },
    {  61, "svc_HLTVStatus" },
    {  62, "svc_ServerSteamID" },
    {  63, "svc_FullFrameSplit" },
    {  70, "svc_HltvReplay" },
    {  71, "svc_Broadcast_Command" },
    // CLC_* (we may observe these too if dispatcher is also called outgoing)
    {  32, "clc_ClientInfo" },
    {  33, "clc_Move" },
    {  34, "clc_VoiceData" },
    {  35, "clc_BaselineAck" },
    {  36, "clc_ListenEvents" },
    {  37, "clc_RespondCvarValue" },
    {  38, "clc_FileCRCCheck" },
    {  39, "clc_LoadingProgress" },
    // Common user message subtypes (EBaseUserMessages starts at 100,
    // ECsgoUserMessages starts at 200 in CS2)
    { 100, "UM_AchievementEvent" },
    { 101, "UM_CloseCaption" },
    { 102, "UM_CloseCaptionDirect" },
    { 103, "UM_CurrentTimescale" },
    { 104, "UM_DesiredTimescale" },
    { 105, "UM_Fade" },
    { 106, "UM_GameTitle" },
    { 107, "UM_HudMsg" },
    { 108, "UM_HudText" },
    { 109, "UM_ColoredText" },
    { 110, "UM_RequestState" },
    { 111, "UM_ResetHUD" },
    { 112, "UM_Rumble" },
    { 113, "UM_SayText" },
    { 114, "UM_SayText2" },
    { 115, "UM_SayTextChannel" },
    { 116, "UM_Shake" },
    { 117, "UM_ShakeDir" },
    { 118, "UM_TextMsg" },
    { 124, "UM_VoiceMask" },
    { 128, "UM_PlayResponseConditional" },
    // CS2-specific user messages (CSUM_*) — partial mapping
    { 138, "CSUM_VGUIMenu_or_similar" },
    { 144, "CSUM_VoteFailed" },
    { 145, "CSUM_VoteStart" },
    { 156, "CSUM_BarTime_or_Geiger" },
    { 157, "CSUM_KillCam" },
    { 160, "CSUM_DamageReport" },
    { 162, "CSUM_RawAudio" },
    { 201, "CSUM_MatchEndConditions" },
    { 205, "CSUM_DisconnectToLobby" },
    { 207, "CSUM_ServerRankUpdate" },
    { 208, "CSUM_ServerRankRevealAll" },
    { 209, "CSUM_RoundEndReportData" },
    { 210, "CSUM_AdjustMoney" },
    { 322, "CSUM_StunHud" },
    { 325, "CSUM_ScoreLeaderboardData" },
    { 327, "CSUM_PlayerDecalDigitalSignature" },
    { 334, "CSUM_GlowPropTurnOff" },
    { 336, "CSUM_PlayerCashSpendingNotice" },
    { 369, "CSUM_TimerReplaceConvar_or_similar" },
    { 389, "CSUM_ItemDrop" },
    { 400, "CSUM_RoundEnd" },
    { 452, "CSUM_PlayerStatsUpdate" },
    { 453, "CSUM_GameInstructorNudge" },
};

static const char* MsgTypeName(uint32_t id)
{
    for (auto& e : kTypeNames) if (e.id == id) return e.name;
    return "?";
}

// ============================================================================
// Per-type running stats (Welford)
// ============================================================================
struct TypeStats {
    uint64_t count;
    double   mean;
    double   m2;             // sum of squared deviations
    uint32_t max_size;
    uint64_t first_seen_seq;
    uint64_t last_seen_us;
};

static TypeStats g_typeStats[cfg::kMaxTypeId] = {};

// Welford update — caller must hold no lock (this is per-type, single-writer per type)
static void StatsObserve(uint32_t type_id, uint32_t size, uint64_t now_us, uint64_t seq)
{
    if (type_id >= cfg::kMaxTypeId) return;
    TypeStats& s = g_typeStats[type_id];

    if (s.count == 0) s.first_seen_seq = seq;

    s.count += 1;
    double delta = (double)size - s.mean;
    s.mean += delta / (double)s.count;
    double delta2 = (double)size - s.mean;
    s.m2 += delta * delta2;
    if (size > s.max_size) s.max_size = size;
    s.last_seen_us = now_us;
}

// ============================================================================
// Anomaly detection
// ============================================================================
static uint32_t ClassifyAnomalies(uint32_t type_id, uint32_t size,
                                  const uint8_t* preview, size_t preview_len)
{
    if (type_id >= cfg::kMaxTypeId) return anom::kNovel; // out-of-range = novel by definition
    TypeStats& s = g_typeStats[type_id];

    uint32_t flags = 0;

    // Novel: never seen before (count==1 means this is the FIRST observation)
    if (s.count <= 1) flags |= anom::kNovel;
    else if (s.count <= cfg::kRareCountThresh) flags |= anom::kRare;

    // Size outlier — requires enough samples to compute meaningful stddev
    if (size > cfg::kSizeAbsThresh) flags |= anom::kSizeOutlr;
    else if (s.count >= 8) {
        double variance = s.m2 / (double)(s.count - 1);
        double stddev = sqrt(variance);
        double threshold = s.mean + cfg::kSigmaThresh * stddev;
        if ((double)size > threshold || size > s.max_size * 2) flags |= anom::kSizeOutlr;
    }

    // Bad varint: NOTE this scans the C++ struct prefix (vtable + fields), not
    // the serialized wire bytes. Real wire-byte varint validation requires a
    // lower-level hook (CNetChan::ProcessMessages or per-PB Unserialize).
    // Disabled in v1.1 — generates false positives on every entry whose vtable
    // pointer happens to look like a varint chain.
    (void)preview; (void)preview_len;

    return flags;
}

// ============================================================================
// NDJSON output helpers (single-line JSON per entry)
// ============================================================================
static void JsonEscape(const char* in, char* out, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 6 < cap; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\\' || c == '"') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '\t') { out[o++] = '\\'; out[o++] = 't'; }
        else if (c < 0x20) { o += sprintf_s(out + o, cap - o, "\\u%04x", c); }
        else { out[o++] = (char)c; }
    }
    out[o] = '\0';
}

static void HexAppend(char* out, size_t cap, const uint8_t* in, size_t n)
{
    static const char H[] = "0123456789abcdef";
    size_t o = strlen(out);
    for (size_t i = 0; i < n && o + 2 < cap; ++i) {
        out[o++] = H[in[i] >> 4];
        out[o++] = H[in[i] & 0xF];
    }
    out[o] = '\0';
}

static void FlagsToStr(uint32_t flags, char* out, size_t cap)
{
    out[0] = '[';
    out[1] = '\0';
    bool first = true;
    auto add = [&](const char* s) {
        if (!first) strcat_s(out, cap, ",");
        strcat_s(out, cap, "\"");
        strcat_s(out, cap, s);
        strcat_s(out, cap, "\"");
        first = false;
    };
    if (flags & anom::kNovel)     add("novel");
    if (flags & anom::kRare)      add("rare");
    if (flags & anom::kSizeOutlr) add("size_outlier");
    if (flags & anom::kBadVarint) add("bad_varint");
    strcat_s(out, cap, "]");
}

// ============================================================================
// Message ring buffer (in-memory, no I/O on hot path)
// ============================================================================
struct MsgEntry {
    uint64_t ts_us;
    uint64_t seq;
    uint32_t type_id;
    uint32_t preview_len;
    uint32_t pb_size;          // size from PB->vtable[4] (0 if unavailable)
    uint32_t flags;            // anomaly bits at time of capture
    void*    pb_ptr;
    void*    caller_ra;
    uint8_t  preview[cfg::kPreviewBytes];
};

static MsgEntry g_msgRing[cfg::kRingMessages] = {};
static std::atomic<uint64_t> g_ringHead{0};   // monotonic write index; (head-1) % N = last write

static MsgEntry* RingNext()
{
    uint64_t idx = g_ringHead.fetch_add(1, std::memory_order_acq_rel);
    return &g_msgRing[idx % cfg::kRingMessages];
}

// Snapshot a copy of the ring (in correct chronological order, oldest first)
// Returns count of valid entries.
static size_t RingSnapshot(MsgEntry* out, size_t out_cap)
{
    uint64_t head = g_ringHead.load(std::memory_order_acquire);
    size_t n = head < cfg::kRingMessages ? (size_t)head : cfg::kRingMessages;
    if (n > out_cap) n = out_cap;
    uint64_t start = head > cfg::kRingMessages ? (head - cfg::kRingMessages) : 0;
    for (size_t i = 0; i < n; ++i) {
        out[i] = g_msgRing[(start + i) % cfg::kRingMessages];
    }
    return n;
}

// ============================================================================
// Reason name resolver (calls engine2 sub_180234140)
// ============================================================================
typedef void* (__fastcall* fnReasonName_t)(void* outUtlString, unsigned int reason, const char* extra);
static fnReasonName_t s_ReasonName = nullptr;

// CUtlString in Source 2 is a single pointer to a heap-allocated cstr (or null).
// sub_180234140 zeroes [a1] then calls CUtlString::Set / CUtlString::Format which
// allocates a heap copy and stores its pointer at *(char**)a1. We leak the heap
// allocation per call — Disconnect fires at most once per match.
struct UtlStringStub { const char* str; uint64_t pad[7]; };

static void ResolveReason(unsigned int reason, char* out, size_t cap)
{
    if (!s_ReasonName) { _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason); return; }

    UtlStringStub s = {};
    __try {
        s_ReasonName(&s, reason, nullptr);
        if (s.str) strncpy_s(out, cap, s.str, _TRUNCATE);
        else _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason);
    }
}

// v1.4: vtable-based size detection is permanently disabled.
//
// Three iterations (v1.2 slot 4=Clone wrong, v1.2 slot 13=ByteSize chained
// crashes, v1.3 slot 14=GetCachedSize still crashes on non-CNetMessagePB
// pointers whose vtable happens to land in engine2/client.dll range) showed
// that ANY vtable call from this hook is unsafe.
//
// Root cause: the dispatcher's early-return checks
//   if (!a4 || !qword_18090A1A0 || !*(byte*)(qword_18090A1A0 + 2897224)
//       || sub_180412D40()) return 0;
// mean callers sometimes pass placeholder/invalid PB pointers expecting the
// dispatcher to no-op. Our hook fires BEFORE that check, so we'd call slot 14
// on a non-PB object whose virtual method does its own this-deref and crashes.
//
// We get oversized-message detection for free from hk_BitbufErr (bf_read
// overflow callback) — it fires at the exact instant the bitstream parser runs
// past the buffer end, with the parsing context name and caller RVA. That's a
// strictly better signal than a precomputed size: it tells us WHICH parser
// tripped, not just which message looked big in advance.
static uint32_t TryGetPbSize(void* /*msgPB*/) { return 0; }

// Filesystem-safe filename slug from arbitrary text (replaces non-alnum-or-_- with _)
static void SlugForFilename(const char* in, char* out, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < cap; ++i) {
        char c = in[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                  || c == '_' || c == '-' || c == '.';
        out[o++] = ok ? c : '_';
    }
    out[o] = '\0';
}

// ============================================================================
// NDJSON writers
// ============================================================================
static void WriteEntryJson(FILE* fp, const MsgEntry& e, const char* event)
{
    if (!fp) return;
    char hex[cfg::kPreviewBytes * 2 + 1] = {};
    HexAppend(hex, sizeof(hex), e.preview, e.preview_len);
    char flags[128];
    FlagsToStr(e.flags, flags, sizeof(flags));
    fprintf(fp,
        "{\"ev\":\"%s\",\"seq\":%llu,\"ts_us\":%llu,\"type\":%u,\"name\":\"%s\",\"size\":%u,\"pb\":\"%p\",\"ra\":\"%p\",\"plen\":%u,\"flags\":%s,\"hex\":\"%s\"}\n",
        event,
        (unsigned long long)e.seq,
        (unsigned long long)e.ts_us,
        e.type_id,
        MsgTypeName(e.type_id),
        e.pb_size,
        e.pb_ptr,
        e.caller_ra,
        e.preview_len,
        flags,
        hex);
    fflush(fp);
}

static void WriteSessionEvent(const char* fmt, ...)
{
    if (!g_sess_fp) return;
    uint64_t us = NowMicros();
    fprintf(g_sess_fp, "{\"ev\":\"session\",\"ts_us\":%llu,\"msg\":\"", (unsigned long long)us);
    va_list ap; va_start(ap, fmt);
    char buf[1024];
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    char esc[2048];
    JsonEscape(buf, esc, sizeof(esc));
    fputs(esc, g_sess_fp);
    fputs("\"}\n", g_sess_fp);
    fflush(g_sess_fp);
}

// ============================================================================
// Hook handlers
// ============================================================================

// --- Disconnect: CNetworkGameClient::Disconnect(this, uint reason, int64 extra)
typedef __int64 (__fastcall* fnDisconnect_t)(void* thisPtr, unsigned int reason, __int64 extra);
static fnDisconnect_t o_Disconnect = nullptr;

static void FlushDisconnect(unsigned int reason, void* caller_ra);

static __int64 __fastcall hk_Disconnect(void* thisPtr, unsigned int reason, __int64 extra)
{
    void* ra = _ReturnAddress();
    __try {
        FlushDisconnect(reason, ra);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        WriteSessionEvent("FlushDisconnect SEH bailout reason=%u", reason);
    }
    return o_Disconnect(thisPtr, reason, extra);
}

// --- NetMessage Dispatcher: msgType at *(uint32_t*)(arg2 + 0x18); PB ptr in r9
typedef char (__fastcall* fnNetDispatch_t)(void* a1, void* msgMeta, void* a3, void** msgPB);
static fnNetDispatch_t o_NetDispatch = nullptr;

static char __fastcall hk_NetDispatch(void* a1, void* msgMeta, void* a3, void** msgPB)
{
    void* ra = _ReturnAddress();

    uint32_t type_id = 0xFFFFFFFFu;
    SafeRead((const uint8_t*)msgMeta + 0x18, &type_id, sizeof(type_id));

    // Real serialized size from PB vtable (0 if unavailable / unsafe)
    uint32_t pb_size = TryGetPbSize(msgPB);

    // Capture into ring buffer
    MsgEntry* e = RingNext();
    e->ts_us = NowMicros();
    e->seq = g_msg_seq.fetch_add(1, std::memory_order_relaxed);
    e->type_id = type_id;
    e->pb_ptr = (void*)msgPB;
    e->caller_ra = ra;
    e->pb_size = pb_size;

    // Preview bytes: capture from the PB object (first kPreviewBytes raw bytes
    // of the C++ struct — vtable + member fields, NOT serialized wire bytes)
    e->preview_len = (uint32_t)SafeReadBytes(msgPB, e->preview, cfg::kPreviewBytes);

    // Use real serialized size for stats/heuristics (preview_len is a const cap)
    StatsObserve(type_id, pb_size, e->ts_us, e->seq);
    e->flags = ClassifyAnomalies(type_id, pb_size, e->preview, e->preview_len);

    // Per-flag tally for summary.txt
    if (e->flags & anom::kNovel) g_novelCount.fetch_add(1, std::memory_order_relaxed);
    if (e->flags & anom::kRare)  g_rareCount.fetch_add(1, std::memory_order_relaxed);

    // If anomalous, also write to anomalies.ndjson immediately
    if (e->flags) {
        uint64_t prev = g_anom_count.fetch_add(1, std::memory_order_relaxed);
        if (prev < cfg::kMaxAnomalyEntries) {
            EnterCriticalSection(&g_anomCs);
            WriteEntryJson(g_anom_fp, *e, "anom");
            LeaveCriticalSection(&g_anomCs);
        }
    }

    return o_NetDispatch(a1, msgMeta, a3, msgPB);
}

// --- bf_read overflow callback: void(int err_type, const char* ctx_name)
// err_type: 0 = out-of-range value, 1 = buffer overrun
//
// v1.5 extended capture: this is the smoking-gun moment for the exploit.
// Three additions over the v1.4 minimal log:
//   5a — RtlCaptureStackBackTrace (safe Win32 API): full parser call chain
//   5b — RingSnapshot of last kBitbufRecentMsgs messages: causal context
//   5c — heuristic stack scan for a bf_read candidate: {void*, int, int} where
//        m_pData looks like a heap ptr, m_nDataBits sensible, m_iCurBit valid.
//        If found, SafeReadBytes its buffer for the actual wire bytes around
//        the overflow site. All SEH-wrapped — confidence flag in output.
typedef void (__fastcall* fnBitbufErr_t)(int err_type, const char* ctx);
static fnBitbufErr_t o_BitbufErr = nullptr;

// Annotate an address as "mod+offset" if it lies in engine2.dll or client.dll
static void FormatAddrRva(uintptr_t addr, char* out, size_t cap)
{
    if (addr >= g_engine2Base && addr < g_engine2End) {
        _snprintf_s(out, cap, _TRUNCATE, "engine2+0x%llx",
            (unsigned long long)(addr - g_engine2Base));
    } else if (addr >= g_clientBase && addr < g_clientEnd) {
        _snprintf_s(out, cap, _TRUNCATE, "client+0x%llx",
            (unsigned long long)(addr - g_clientBase));
    } else {
        _snprintf_s(out, cap, _TRUNCATE, "0x%llx", (unsigned long long)addr);
    }
}

// Best-effort bf_read scan. Inspects bytes near caller's stack frame looking
// for a struct that LOOKS like { void* m_pData; int m_nDataBits; int m_iCurBit; }
// — bf_read's leading 16 bytes. Returns true if a plausible candidate found.
// Heuristic and SEH-wrapped; expected to miss often. Even one good hit per
// real exploit capture is invaluable.
struct BfReadGuess {
    void*    m_pData;
    uint32_t m_nDataBits;
    uint32_t m_iCurBit;
};

static bool TryFindBfRead(void* stack_window_base, size_t window_bytes, BfReadGuess* out)
{
    if (!out || !stack_window_base) return false;

    __try {
        const uint8_t* p = (const uint8_t*)stack_window_base;
        // Walk in 8-byte steps; bf_read is naturally 8-byte aligned
        for (size_t off = 0; off + 16 <= window_bytes; off += 8) {
            void* m_pData = *(void**)(p + off);
            uint32_t m_nDataBits = *(uint32_t*)(p + off + 8);
            uint32_t m_iCurBit   = *(uint32_t*)(p + off + 12);

            uintptr_t data_addr = (uintptr_t)m_pData;
            // m_pData should be a plausible heap address, 4-byte aligned
            if (data_addr < 0x10000 || data_addr > 0x7FFFFFFFFFFFULL) continue;
            if ((data_addr & 0x3) != 0) continue;
            // bit counters should be sane
            if (m_nDataBits == 0 || m_nDataBits > 16u * 1024u * 1024u * 8u) continue;
            if (m_iCurBit > m_nDataBits + 32) continue;  // allow small over-shoot
            // Quick probe — is the data ptr actually readable?
            uint8_t probe = 0;
            if (!SafeRead(m_pData, &probe, 1)) continue;

            out->m_pData     = m_pData;
            out->m_nDataBits = m_nDataBits;
            out->m_iCurBit   = m_iCurBit;
            return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return false;
}

static void __fastcall hk_BitbufErr(int err_type, const char* ctx)
{
    void* ra = _ReturnAddress();
    void* ret_addr_slot = _AddressOfReturnAddress();
    uint64_t us = NowMicros();
    uint64_t seq = g_msg_seq.fetch_add(1, std::memory_order_relaxed);

    g_bitbufErrCount.fetch_add(1, std::memory_order_relaxed);

    char ctxbuf[128] = "(null)";
    if (ctx) {
        __try {
            strncpy_s(ctxbuf, ctx, _TRUNCATE);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            strcpy_s(ctxbuf, "<bad ptr>");
        }
    }
    char ctxesc[256];
    JsonEscape(ctxbuf, ctxesc, sizeof(ctxesc));

    uintptr_t ra_rva = g_engine2Base ? ((uintptr_t)ra - g_engine2Base) : 0;

    // 5a. Stack backtrace (safe Win32 API) — capture BEFORE entering the CS so
    // we don't include our own bookkeeping in the trace.
    void* frames[cfg::kBacktraceFrames] = {};
    USHORT nFrames = RtlCaptureStackBackTrace(0, cfg::kBacktraceFrames, frames, NULL);

    // 5c. Best-effort bf_read scan from caller's stack — also captured early so
    // the caller's stack frame is as close to the failure as possible.
    BfReadGuess guess = {};
    bool guess_ok = false;
    if (ret_addr_slot) {
        // Scan the kBfReadScanBytes immediately above the return-address slot
        // (i.e. caller's local-variable area).
        guess_ok = TryFindBfRead((uint8_t*)ret_addr_slot + 8, cfg::kBfReadScanBytes, &guess);
    }
    uint8_t bfBuf[cfg::kBfReadDumpBytes] = {};
    size_t bfBufLen = 0;
    if (guess_ok) {
        bfBufLen = SafeReadBytes(guess.m_pData, bfBuf, cfg::kBfReadDumpBytes);
    }

    // Everything past here touches static scratch buffers + the anomaly file.
    // CS serializes concurrent bitbuf_err events from multiple game threads.
    EnterCriticalSection(&g_anomCs);

    // 5b. Snapshot trailing kBitbufRecentMsgs from ring (under CS — uses static
    // scratch). RingSnapshot writes oldest-first; we take the tail.
    static MsgEntry big[cfg::kRingMessages];
    static MsgEntry tail_snap[cfg::kBitbufRecentMsgs];
    size_t bigN = RingSnapshot(big, cfg::kRingMessages);
    size_t tailStart = bigN > cfg::kBitbufRecentMsgs ? bigN - cfg::kBitbufRecentMsgs : 0;
    size_t tailN = bigN - tailStart;
    for (size_t i = 0; i < tailN; ++i) tail_snap[i] = big[tailStart + i];

    if (g_anom_fp) {
        // Opening with extended schema
        fprintf(g_anom_fp,
            "{\"ev\":\"bitbuf_err\",\"seq\":%llu,\"ts_us\":%llu,\"err_type\":%d,\"ctx\":\"%s\",\"ra\":\"%p\",\"ra_rva\":\"0x%llx\"",
            (unsigned long long)seq, (unsigned long long)us, err_type, ctxesc, ra, (unsigned long long)ra_rva);

        // Backtrace
        fputs(",\"backtrace\":[", g_anom_fp);
        for (USHORT i = 0; i < nFrames; ++i) {
            char addr_str[64];
            FormatAddrRva((uintptr_t)frames[i], addr_str, sizeof(addr_str));
            fprintf(g_anom_fp, "%s\"%s\"", i == 0 ? "" : ",", addr_str);
        }
        fputs("]", g_anom_fp);

        // Recent ring entries (compact: just seq + type + name)
        fputs(",\"recent\":[", g_anom_fp);
        for (size_t i = 0; i < tailN; ++i) {
            fprintf(g_anom_fp,
                "%s{\"seq\":%llu,\"ts_us\":%llu,\"type\":%u,\"name\":\"%s\"}",
                i == 0 ? "" : ",",
                (unsigned long long)tail_snap[i].seq,
                (unsigned long long)tail_snap[i].ts_us,
                tail_snap[i].type_id,
                MsgTypeName(tail_snap[i].type_id));
        }
        fputs("]", g_anom_fp);

        // bf_read scan result
        if (guess_ok && bfBufLen > 0) {
            char hex[cfg::kBfReadDumpBytes * 2 + 1] = {};
            HexAppend(hex, sizeof(hex), bfBuf, bfBufLen);
            fprintf(g_anom_fp,
                ",\"bf_read_confidence\":\"heuristic_match\",\"bf_read\":{\"m_pData\":\"%p\",\"m_nDataBits\":%u,\"m_iCurBit\":%u,\"data_hex\":\"%s\"}",
                guess.m_pData, guess.m_nDataBits, guess.m_iCurBit, hex);
        } else {
            fputs(",\"bf_read_confidence\":\"none\"", g_anom_fp);
        }

        fputs("}\n", g_anom_fp);
        fflush(g_anom_fp);
    }
    LeaveCriticalSection(&g_anomCs);

    o_BitbufErr(err_type, ctx);
}

// ============================================================================
// summary.txt — human-readable session digest. Written on every disconnect
// (so partial data survives game crashes) AND on DLL detach.
// ============================================================================
static void WriteSummary(bool session_ended)
{
    char path[MAX_PATH];
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%s\\summary.txt", g_session_dir);

    FILE* fp = nullptr;
    fopen_s(&fp, path, "w");
    if (!fp) return;

    SYSTEMTIME now; GetLocalTime(&now);
    uint64_t now_us = NowMicros();
    double duration_s = (double)now_us / 1'000'000.0;

    uint64_t bitbufErrs    = g_bitbufErrCount.load(std::memory_order_relaxed);
    uint64_t reason5Hits   = g_reason5Count.load(std::memory_order_relaxed);
    uint64_t novelHits     = g_novelCount.load(std::memory_order_relaxed);
    uint64_t rareHits      = g_rareCount.load(std::memory_order_relaxed);
    bool exploit_likely    = (bitbufErrs > 0) || (reason5Hits > 0);

    // Header
    if (exploit_likely) {
        fputs("================================================================\n", fp);
        fputs(" EXPLOIT LIKELY CAPTURED -- please send this whole folder back\n", fp);
        fputs("================================================================\n\n", fp);
    }

    fprintf(fp, "overflow_logger session summary\n");
    fprintf(fp, "build:     %s\n", cfg::kBuildVersion);
    fprintf(fp, "pid:       %lu\n", (unsigned long)GetCurrentProcessId());
    fprintf(fp, "started:   %04d-%02d-%02d %02d:%02d:%02d\n",
        g_sessStart.wYear, g_sessStart.wMonth, g_sessStart.wDay,
        g_sessStart.wHour, g_sessStart.wMinute, g_sessStart.wSecond);
    if (session_ended) {
        fprintf(fp, "ended:     %04d-%02d-%02d %02d:%02d:%02d\n",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    } else {
        fprintf(fp, "ended:     (still running)\n");
    }
    fprintf(fp, "duration:  %.1fs\n\n", duration_s);

    // Hook status
    fprintf(fp, "HOOKS:    Disconnect=%s NetDispatch=%s BitbufErr=%s ReasonResolver=%s\n",
        g_hookOk[0] ? "OK" : "MISS",
        g_hookOk[1] ? "OK" : "MISS",
        g_hookOk[2] ? "OK" : "MISS",
        g_reasonResolverOk ? "OK" : "MISS");
    if (!g_hookOk[0] || !g_hookOk[1] || !g_hookOk[2]) {
        fputs("WARNING: one or more primary hooks failed pattern-scan; capture is incomplete.\n", fp);
        fputs("         CS2 may have been updated. Please notify the developer.\n", fp);
    }
    fputs("\n", fp);

    // Disconnect list
    size_t nDisc = g_discCount.load(std::memory_order_acquire);
    if (nDisc > 32) nDisc = 32;
    fprintf(fp, "DISCONNECTS (%zu):\n", nDisc);
    for (size_t i = 0; i < nDisc; ++i) {
        DiscRecord& r = g_discList[i];
        double ts_s = (double)r.ts_us / 1'000'000.0;
        const char* arrow = (r.reason == 5) ? "  <-- REASON 5 (Overflow error.)" : "";
        fprintf(fp, "  ts=%7.1fs  reason=%-4u %-52s  dump=%s%s\n",
            ts_s, r.reason, r.reason_name, r.dump_filename, arrow);
    }
    fputs("\n", fp);

    // Exploit indicators
    fputs("EXPLOIT INDICATORS:\n", fp);
    fprintf(fp, "  bitbuf_err events:           %llu\n", (unsigned long long)bitbufErrs);
    fprintf(fp, "  reason=5 disconnects:        %llu\n", (unsigned long long)reason5Hits);
    fprintf(fp, "  novel type_ids seen:         %llu\n", (unsigned long long)novelHits);
    fprintf(fp, "  rare type_ids seen:          %llu\n", (unsigned long long)rareHits);
    fprintf(fp, "\nEXPLOIT LIKELY CAPTURED?       %s\n\n", exploit_likely ? "YES" : "NO");

    if (exploit_likely) {
        fputs("WHAT TO SEND BACK: zip this entire folder. Files of interest:\n", fp);
        for (size_t i = 0; i < nDisc; ++i) {
            if (g_discList[i].reason == 5) {
                fprintf(fp, "  - %s  (the kick)\n", g_discList[i].dump_filename);
            }
        }
        if (bitbufErrs > 0) {
            fputs("  - anomalies.ndjson  (contains the bitbuf_err event with parser context)\n", fp);
        }
        fputs("\n", fp);
    }

    // Top message types (snapshot stats and sort)
    struct TopEntry { uint32_t id; uint64_t count; };
    TopEntry top[20] = {};
    size_t topN = 0;
    for (uint32_t id = 0; id < cfg::kMaxTypeId; ++id) {
        uint64_t c = g_typeStats[id].count;
        if (c == 0) continue;
        // insertion-sort into top[]
        TopEntry candidate = { id, c };
        size_t pos = topN < 20 ? topN : 20;
        for (size_t i = 0; i < (topN < 20 ? topN : 20); ++i) {
            if (top[i].count < candidate.count) { pos = i; break; }
        }
        if (pos < 20) {
            size_t shift_end = topN < 20 ? topN : 19;
            for (size_t i = shift_end; i > pos; --i) top[i] = top[i - 1];
            top[pos] = candidate;
            if (topN < 20) ++topN;
        }
    }
    fputs("TOP MESSAGE TYPES:\n", fp);
    for (size_t i = 0; i < topN && i < 15; ++i) {
        fprintf(fp, "  %7llu  type=%-4u %s\n",
            (unsigned long long)top[i].count, top[i].id, MsgTypeName(top[i].id));
    }

    fclose(fp);
}

// ============================================================================
// Flush logic — dumps ring on Disconnect
// ============================================================================
static void FlushDisconnect(unsigned int reason, void* caller_ra)
{
    char reason_name[128];
    ResolveReason(reason, reason_name, sizeof(reason_name));

    uint64_t us = NowMicros();
    uintptr_t ra_rva = g_engine2Base ? ((uintptr_t)caller_ra - g_engine2Base) : 0;
    uint64_t dump_idx = g_disc_dump_count.fetch_add(1, std::memory_order_relaxed);

    EnterCriticalSection(&g_flushCs);

    char reason_slug[128];
    SlugForFilename(reason_name, reason_slug, sizeof(reason_slug));

    char path[MAX_PATH];
    _snprintf_s(path, sizeof(path), _TRUNCATE,
        "%s\\disconnect-%llu-%03u-%s.ndjson",
        g_session_dir, (unsigned long long)us, reason, reason_slug);

    // Record into disconnect history for summary.txt. The full file is at `path`,
    // but for the summary we just need the basename.
    if (reason == 5) g_reason5Count.fetch_add(1, std::memory_order_relaxed);
    size_t discIdx = g_discCount.fetch_add(1, std::memory_order_relaxed);
    if (discIdx < 32) {
        DiscRecord& r = g_discList[discIdx];
        r.ts_us = us;
        r.reason = reason;
        strncpy_s(r.reason_name, reason_name, _TRUNCATE);
        const char* basename = strrchr(path, '\\');
        strncpy_s(r.dump_filename, basename ? basename + 1 : path, _TRUNCATE);
    }

    FILE* fp = nullptr;
    fopen_s(&fp, path, "w");
    if (fp) {
        // Header entry
        fprintf(fp,
            "{\"ev\":\"disconnect\",\"ts_us\":%llu,\"reason\":%u,\"reason_name\":\"%s\",\"ra\":\"%p\",\"ra_rva\":\"0x%llx\",\"dump_idx\":%llu}\n",
            (unsigned long long)us, reason, reason_name, caller_ra, (unsigned long long)ra_rva,
            (unsigned long long)dump_idx);

        // Ring snapshot
        static MsgEntry snap[cfg::kRingMessages];
        size_t n = RingSnapshot(snap, cfg::kRingMessages);
        for (size_t i = 0; i < n; ++i) {
            WriteEntryJson(fp, snap[i], "msg");
        }

        // Stats snapshot for types observed in the window
        bool reported[cfg::kMaxTypeId] = {};
        for (size_t i = 0; i < n; ++i) {
            uint32_t t = snap[i].type_id;
            if (t < cfg::kMaxTypeId && !reported[t]) {
                reported[t] = true;
                TypeStats& s = g_typeStats[t];
                double variance = s.count > 1 ? s.m2 / (double)(s.count - 1) : 0.0;
                double stddev = sqrt(variance);
                fprintf(fp,
                    "{\"ev\":\"stat\",\"type\":%u,\"name\":\"%s\",\"count\":%llu,\"mean\":%.2f,\"stddev\":%.2f,\"max\":%u}\n",
                    t, MsgTypeName(t), (unsigned long long)s.count, s.mean, stddev, s.max_size);
            }
        }

        fclose(fp);
    }

    WriteSessionEvent("Disconnect reason=%u name=%s ra=%p ra_rva=0x%llx dump=%s",
        reason, reason_name, caller_ra, (unsigned long long)ra_rva, path);

    // Refresh summary.txt on every disconnect (partial data survives game crash).
    // Reason 59 (NETWORK_DISCONNECT_EXITING) is the engine's "we're quitting"
    // signal — treat it as the definitive session end since DllMain DETACH may
    // not fire if CS2 exits via TerminateProcess or with a torn-down CRT.
    bool session_ending = (reason == 59);
    WriteSummary(/*session_ended=*/session_ending);

    LeaveCriticalSection(&g_flushCs);
}

// ============================================================================
// Pattern scanning
// ============================================================================
static void* GetModuleBase(const wchar_t* name)
{
    return (void*)GetModuleHandleW(name);
}

static uint8_t* FindPattern(void* moduleBase, const char* pattern)
{
    if (!moduleBase) return nullptr;
    auto base = (uint8_t*)moduleBase;
    auto dos = (IMAGE_DOS_HEADER*)base;
    auto nt  = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    uint32_t size = nt->OptionalHeader.SizeOfImage;

    struct PatByte { uint8_t v; bool wild; };
    PatByte pat[256];
    int n = 0;
    for (const char* p = pattern; *p && n < 256; ) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (*p == '?') {
            pat[n++] = { 0, true };
            ++p;
            if (*p == '?') ++p;
        } else {
            auto h = [](char c) -> uint8_t {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return 0;
            };
            pat[n++] = { (uint8_t)((h(p[0]) << 4) | h(p[1])), false };
            p += 2;
        }
    }
    for (uint32_t i = 0; i + n < size; ++i) {
        bool match = true;
        for (int j = 0; j < n; ++j) {
            if (!pat[j].wild && base[i + j] != pat[j].v) { match = false; break; }
        }
        if (match) return base + i;
    }
    return nullptr;
}

// ============================================================================
// Init thread + DllMain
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
    _snprintf_s(g_sess_path, sizeof(g_sess_path), _TRUNCATE, "%s\\session.log", g_session_dir);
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
    g_engine2Base = (uintptr_t)engine2;
    g_engine2End  = ModuleEnd(engine2);
    WriteSessionEvent("engine2.dll base=%p end=0x%llx", engine2, (unsigned long long)g_engine2End);

    // client.dll may not be loaded yet at this point but will be by the time we
    // see netmessages; refresh on every TryGetPbSize call would be costly, so
    // grab it now if available and re-check lazily.
    HMODULE clientMod = GetModuleHandleW(L"client.dll");
    if (clientMod) {
        g_clientBase = (uintptr_t)clientMod;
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
        uint8_t* addr = FindPattern(engine2, h.pattern);
        if (!addr) {
            WriteSessionEvent("PATTERN MISS: %s", h.name);
            ++hook_idx;
            continue;
        }
        WriteSessionEvent("%s found @ %p (rva 0x%llx)", h.name, addr, (unsigned long long)((uintptr_t)addr - g_engine2Base));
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
    uint8_t* reasonNameFn = FindPattern(engine2,
        "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 60 48 63 EA 49 8B D8 48 8B F9 81 FD A4 00 00 00 77 64");
    if (reasonNameFn) {
        s_ReasonName = (fnReasonName_t)reasonNameFn;
        g_reasonResolverOk = true;
        WriteSessionEvent("ReasonNameResolver @ %p (rva 0x%llx)",
            reasonNameFn, (unsigned long long)((uintptr_t)reasonNameFn - g_engine2Base));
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
