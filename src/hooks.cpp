// hooks.cpp — implementation of the three hook detours, plus FlushDisconnect
// (called from hk_Disconnect) and the supporting bf_read heuristic scan that
// hk_BitbufErr uses when capturing extended overflow context.
#include "hooks.h"

#include "state.h"
#include "output.h"

#include <cstring>
#include <intrin.h>
#include <math.h>

// ============================================================================
// MinHook trampolines (populated at hook install time)
// ============================================================================
fnDisconnect_t  o_Disconnect  = nullptr;
fnNetDispatch_t o_NetDispatch = nullptr;
fnBitbufErr_t   o_BitbufErr   = nullptr;

// ============================================================================
// TryGetPbSize — permanently disabled (returns 0).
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
// ============================================================================
std::uint32_t TryGetPbSize(void* /*msgPB*/) { return 0; }

// ============================================================================
// hk_Disconnect — CNetworkGameClient::Disconnect(this, uint reason, int64 extra)
// ============================================================================
__int64 __fastcall hk_Disconnect(void* thisPtr, unsigned int reason, __int64 extra)
{
    void* ra = _ReturnAddress();
    __try {
        FlushDisconnect(reason, ra);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        WriteSessionEvent("FlushDisconnect SEH bailout reason=%u", reason);
    }
    return o_Disconnect(thisPtr, reason, extra);
}

// ============================================================================
// hk_NetDispatch — NetMessage Dispatcher
// msgType at *(uint32_t*)(arg2 + 0x18); PB ptr in r9
// ============================================================================
char __fastcall hk_NetDispatch(void* a1, void* msgMeta, void* a3, void** msgPB)
{
    void* ra = _ReturnAddress();

    std::uint32_t type_id = 0xFFFFFFFFu;
    SafeRead((const std::uint8_t*)msgMeta + 0x18, &type_id, sizeof(type_id));

    // Real serialized size from PB vtable (0 — disabled, see TryGetPbSize note)
    std::uint32_t pb_size = TryGetPbSize(msgPB);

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
    e->preview_len = (std::uint32_t)SafeReadBytes(msgPB, e->preview, cfg::kPreviewBytes);

    // Use real serialized size for stats/heuristics (preview_len is a const cap)
    StatsObserve(type_id, pb_size, e->ts_us, e->seq);
    e->flags = ClassifyAnomalies(type_id, pb_size, e->preview, e->preview_len);

    // Per-flag tally for summary.txt
    if (e->flags & anom::kNovel) g_novelCount.fetch_add(1, std::memory_order_relaxed);
    if (e->flags & anom::kRare)  g_rareCount.fetch_add(1, std::memory_order_relaxed);

    // If anomalous, also write to anomalies.ndjson immediately
    if (e->flags) {
        std::uint64_t prev = g_anom_count.fetch_add(1, std::memory_order_relaxed);
        if (prev < cfg::kMaxAnomalyEntries) {
            EnterCriticalSection(&g_anomCs);
            WriteEntryJson(g_anom_fp, *e, "anom");
            LeaveCriticalSection(&g_anomCs);
        }
    }

    return o_NetDispatch(a1, msgMeta, a3, msgPB);
}

// ============================================================================
// hk_BitbufErr — bf_read overflow callback: void(int err_type, const char* ctx)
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
// ============================================================================

namespace {
// Best-effort bf_read scan. Inspects bytes near caller's stack frame looking
// for a struct that LOOKS like { void* m_pData; int m_nDataBits; int m_iCurBit; }
// — bf_read's leading 16 bytes. Returns true if a plausible candidate found.
// Heuristic and SEH-wrapped; expected to miss often. Even one good hit per
// real exploit capture is invaluable.
struct BfReadGuess {
    void*         m_pData;
    std::uint32_t m_nDataBits;
    std::uint32_t m_iCurBit;
};

bool TryFindBfRead(void* stack_window_base, size_t window_bytes, BfReadGuess* out)
{
    if (!out || !stack_window_base) return false;

    __try {
        const std::uint8_t* p = (const std::uint8_t*)stack_window_base;
        // Walk in 8-byte steps; bf_read is naturally 8-byte aligned
        for (size_t off = 0; off + 16 <= window_bytes; off += 8) {
            void* m_pData = *(void**)(p + off);
            std::uint32_t m_nDataBits = *(std::uint32_t*)(p + off + 8);
            std::uint32_t m_iCurBit   = *(std::uint32_t*)(p + off + 12);

            std::uintptr_t data_addr = (std::uintptr_t)m_pData;
            // m_pData should be a plausible heap address, 4-byte aligned
            if (data_addr < 0x10000 || data_addr > 0x7FFFFFFFFFFFULL) continue;
            if ((data_addr & 0x3) != 0) continue;
            // bit counters should be sane
            if (m_nDataBits == 0 || m_nDataBits > 16u * 1024u * 1024u * 8u) continue;
            if (m_iCurBit > m_nDataBits + 32) continue;  // allow small over-shoot
            // Quick probe — is the data ptr actually readable?
            std::uint8_t probe = 0;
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
} // namespace

void __fastcall hk_BitbufErr(int err_type, const char* ctx)
{
    void* ra = _ReturnAddress();
    void* ret_addr_slot = _AddressOfReturnAddress();
    std::uint64_t us = NowMicros();
    std::uint64_t seq = g_msg_seq.fetch_add(1, std::memory_order_relaxed);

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

    std::uintptr_t ra_rva = g_engine2Base ? ((std::uintptr_t)ra - g_engine2Base) : 0;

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
        guess_ok = TryFindBfRead((std::uint8_t*)ret_addr_slot + 8, cfg::kBfReadScanBytes, &guess);
    }
    std::uint8_t bfBuf[cfg::kBfReadDumpBytes] = {};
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
            FormatAddrRva((std::uintptr_t)frames[i], addr_str, sizeof(addr_str));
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
// FlushDisconnect — called from hk_Disconnect. Snapshots the ring buffer to a
// per-disconnect NDJSON file and refreshes summary.txt.
// ============================================================================
void FlushDisconnect(unsigned int reason, void* caller_ra)
{
    char reason_name[128];
    ResolveReason(reason, reason_name, sizeof(reason_name));

    std::uint64_t us = NowMicros();
    std::uintptr_t ra_rva = g_engine2Base ? ((std::uintptr_t)caller_ra - g_engine2Base) : 0;
    std::uint64_t dump_idx = g_disc_dump_count.fetch_add(1, std::memory_order_relaxed);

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

        // Per-type stats for types observed in the window
        bool reported[cfg::kMaxTypeId] = {};
        for (size_t i = 0; i < n; ++i) {
            std::uint32_t t = snap[i].type_id;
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
