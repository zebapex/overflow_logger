// output.cpp — definitions for output helpers declared in output.h
#include "output.h"

#include <cstring>
#include <cstdarg>
#include <cstdio>
#include <math.h>

// ============================================================================
// JSON escape
// ============================================================================
void JsonEscape(const char* in, char* out, size_t cap)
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

// ============================================================================
// Hex append
// ============================================================================
void HexAppend(char* out, size_t cap, const std::uint8_t* in, size_t n)
{
    static const char H[] = "0123456789abcdef";
    size_t o = strlen(out);
    for (size_t i = 0; i < n && o + 2 < cap; ++i) {
        out[o++] = H[in[i] >> 4];
        out[o++] = H[in[i] & 0xF];
    }
    out[o] = '\0';
}

// ============================================================================
// Flags list
// ============================================================================
void FlagsToStr(std::uint32_t flags, char* out, size_t cap)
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
// Address → mod+offset
// ============================================================================
void FormatAddrRva(std::uintptr_t addr, char* out, size_t cap)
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

// ============================================================================
// NDJSON writers
// ============================================================================
void WriteEntryJson(FILE* fp, const MsgEntry& e, const char* event)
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

void WriteSessionEvent(const char* fmt, ...)
{
    if (!g_sess_fp) return;
    std::uint64_t us = NowMicros();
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
// summary.txt — human-readable session digest. Written on every disconnect
// (so partial data survives game crashes) AND on DLL detach.
// ============================================================================
void WriteSummary(bool session_ended)
{
    char path[MAX_PATH];
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%s\\summary.txt", g_session_dir);

    FILE* fp = nullptr;
    fopen_s(&fp, path, "w");
    if (!fp) return;

    SYSTEMTIME now; GetLocalTime(&now);
    std::uint64_t now_us = NowMicros();
    double duration_s = (double)now_us / 1'000'000.0;

    std::uint64_t bitbufErrs  = g_bitbufErrCount.load(std::memory_order_relaxed);
    std::uint64_t reason5Hits = g_reason5Count.load(std::memory_order_relaxed);
    std::uint64_t novelHits   = g_novelCount.load(std::memory_order_relaxed);
    std::uint64_t rareHits    = g_rareCount.load(std::memory_order_relaxed);
    bool exploit_likely       = (bitbufErrs > 0) || (reason5Hits > 0);

    // Banner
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

    // Top message types (snapshot stats and sort by count)
    struct TopEntry { std::uint32_t id; std::uint64_t count; };
    TopEntry top[20] = {};
    size_t topN = 0;
    for (std::uint32_t id = 0; id < cfg::kMaxTypeId; ++id) {
        std::uint64_t c = g_typeStats[id].count;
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
