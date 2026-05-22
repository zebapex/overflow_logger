// util.cpp — definitions for low-level helpers declared in util.h
#include "util.h"

#include <cstring>

// ============================================================================
// Module-bounds globals (set in InitThread)
// ============================================================================
std::uintptr_t g_engine2Base = 0;
std::uintptr_t g_engine2End  = 0;
std::uintptr_t g_clientBase  = 0;
std::uintptr_t g_clientEnd   = 0;

bool VtableInModule(std::uintptr_t p)
{
    if (p >= g_engine2Base && p < g_engine2End) return true;
    if (p >= g_clientBase  && p < g_clientEnd)  return true;
    return false;
}

std::uintptr_t ModuleEnd(void* base)
{
    if (!base) return 0;
    auto b = (std::uint8_t*)base;
    auto dos = (IMAGE_DOS_HEADER*)b;
    auto nt  = (IMAGE_NT_HEADERS*)(b + dos->e_lfanew);
    return (std::uintptr_t)b + nt->OptionalHeader.SizeOfImage;
}

void* GetModuleBase(const wchar_t* name)
{
    return (void*)GetModuleHandleW(name);
}

// ============================================================================
// Time
// ============================================================================
LARGE_INTEGER g_qpcFreq  = {};
LARGE_INTEGER g_qpcStart = {};

std::uint64_t NowMicros()
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (std::uint64_t)((now.QuadPart - g_qpcStart.QuadPart) * 1000000ULL / g_qpcFreq.QuadPart);
}

// ============================================================================
// Safe memory reads
//
// Compute how many readable bytes are available from p without crossing into
// an unmapped or non-readable region. Uses VirtualQuery so it never raises
// an exception (vs. trying-and-catching-AV, which generates noisy first-chance
// exceptions visible in IDA on every small allocation we read past).
//
// Walks contiguous committed-readable pages so we can read a 1KB preview that
// spans page boundaries within the same allocation.
// ============================================================================
size_t ReadableBytesAt(const void* p, size_t want)
{
    if (!p || want == 0) return 0;
    std::uintptr_t addr = (std::uintptr_t)p;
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
        std::uintptr_t region_end = (std::uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        size_t from_here = (size_t)(region_end - addr);
        available += from_here;
        addr += from_here;
    }
    return available < want ? available : want;
}

bool SafeRead(const void* p, void* out, size_t n)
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

size_t SafeReadBytes(const void* p, std::uint8_t* out, size_t cap)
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
// Pattern scan
// ============================================================================
std::uint8_t* FindPattern(void* moduleBase, const char* pattern)
{
    if (!moduleBase) return nullptr;
    auto base = (std::uint8_t*)moduleBase;
    auto dos  = (IMAGE_DOS_HEADER*)base;
    auto nt   = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    std::uint32_t size = nt->OptionalHeader.SizeOfImage;

    struct PatByte { std::uint8_t v; bool wild; };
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
            auto h = [](char c) -> std::uint8_t {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return 0;
            };
            pat[n++] = { (std::uint8_t)((h(p[0]) << 4) | h(p[1])), false };
            p += 2;
        }
    }
    for (std::uint32_t i = 0; i + (std::uint32_t)n < size; ++i) {
        bool match = true;
        for (int j = 0; j < n; ++j) {
            if (!pat[j].wild && base[i + j] != pat[j].v) { match = false; break; }
        }
        if (match) return base + i;
    }
    return nullptr;
}
