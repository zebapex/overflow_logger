// state.cpp — global state definitions + operations declared in state.h.
#include "state.h"

#include <cstdio>
#include <cstring>
#include <math.h>

// ============================================================================
// Global definitions
// ============================================================================
char  g_session_dir[MAX_PATH] = {};
FILE* g_anom_fp = nullptr;
FILE* g_sess_fp = nullptr;
std::atomic<std::uint64_t> g_msg_seq{0};
std::atomic<std::uint64_t> g_anom_count{0};
std::atomic<std::uint64_t> g_disc_dump_count{0};
std::atomic<std::uint64_t> g_bitbufErrCount{0};
std::atomic<std::uint64_t> g_reason5Count{0};
std::atomic<std::uint64_t> g_novelCount{0};
std::atomic<std::uint64_t> g_rareCount{0};
CRITICAL_SECTION g_flushCs;
CRITICAL_SECTION g_anomCs;

bool g_hookOk[3] = {};
bool g_reasonResolverOk = false;

SYSTEMTIME g_sessStart = {};
bool g_initialized = false;

DiscRecord g_discList[32] = {};
std::atomic<size_t> g_discCount{0};

MsgEntry g_msgRing[cfg::kRingMessages] = {};
std::atomic<std::uint64_t> g_ringHead{0};

TypeStats g_typeStats[cfg::kMaxTypeId] = {};

fnReasonName_t s_ReasonName = nullptr;

// ============================================================================
// Ring buffer
// ============================================================================
MsgEntry* RingNext()
{
    std::uint64_t idx = g_ringHead.fetch_add(1, std::memory_order_acq_rel);
    return &g_msgRing[idx % cfg::kRingMessages];
}

size_t RingSnapshot(MsgEntry* out, size_t out_cap)
{
    std::uint64_t head = g_ringHead.load(std::memory_order_acquire);
    size_t n = head < cfg::kRingMessages ? (size_t)head : cfg::kRingMessages;
    if (n > out_cap) n = out_cap;
    std::uint64_t start = head > cfg::kRingMessages ? (head - cfg::kRingMessages) : 0;
    for (size_t i = 0; i < n; ++i) {
        out[i] = g_msgRing[(start + i) % cfg::kRingMessages];
    }
    return n;
}

// ============================================================================
// Per-type stats (Welford) — caller must hold no lock; this is per-type,
// single-writer-per-type in practice (one dispatcher thread).
// ============================================================================
void StatsObserve(std::uint32_t type_id, std::uint32_t size,
                  std::uint64_t now_us, std::uint64_t seq)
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
// Anomaly classification
// ============================================================================
std::uint32_t ClassifyAnomalies(std::uint32_t type_id, std::uint32_t size,
                                const std::uint8_t* preview, size_t preview_len)
{
    if (type_id >= cfg::kMaxTypeId) return anom::kNovel; // out-of-range = novel by definition
    TypeStats& s = g_typeStats[type_id];

    std::uint32_t flags = 0;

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
// Static msgType → name table
//
// NET_Messages (0-15), SVC_Messages (40+), CLC_Messages (32-39), plus higher
// IDs are USER MESSAGE subtypes that the dispatcher fans out individually
// (EBaseUserMessages / ECsgoUserMessages). Names verified from in-binary log
// strings + CSGO/CS2 proto descriptors. Unknown IDs log as "?" which is itself
// a strong novelty signal.
// ============================================================================
namespace {
struct TypeName { std::uint32_t id; const char* name; };
const TypeName kTypeNames[] = {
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
} // namespace

const char* MsgTypeName(std::uint32_t id)
{
    for (auto& e : kTypeNames) if (e.id == id) return e.name;
    return "?";
}

// ============================================================================
// Reason name resolver
//
// CUtlString in Source 2 is a single pointer to a heap-allocated cstr (or null).
// sub_180234140 zeroes [a1] then calls CUtlString::Set / CUtlString::Format which
// allocates a heap copy and stores its pointer at *(char**)a1. We leak the heap
// allocation per call — Disconnect fires at most once per match.
// ============================================================================
namespace {
struct UtlStringStub { const char* str; std::uint64_t pad[7]; };
}

void ResolveReason(unsigned int reason, char* out, size_t cap)
{
    if (!s_ReasonName) {
        _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason);
        return;
    }

    UtlStringStub s = {};
    __try {
        s_ReasonName(&s, reason, nullptr);
        if (s.str) strncpy_s(out, cap, s.str, _TRUNCATE);
        else       _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        _snprintf_s(out, cap, _TRUNCATE, "NETWORK_DISCONNECT_%u", reason);
    }
}

void SlugForFilename(const char* in, char* out, size_t cap)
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
