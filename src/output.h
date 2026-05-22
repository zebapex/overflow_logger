// output.h — disk-output helpers (NDJSON entries, session log, summary.txt)
// and the small string helpers they depend on (JSON escape, hex, flag list).
#pragma once

#include "state.h"
#include <cstdio>
#include <cstdint>

// JSON-escape `in` into `out` up to `cap` bytes. Always null-terminates.
void JsonEscape(const char* in, char* out, size_t cap);

// Append `n` bytes of `in` as lowercase hex to `out` (which must already be
// a null-terminated C string). Will not exceed `cap`.
void HexAppend(char* out, size_t cap, const std::uint8_t* in, size_t n);

// Render anomaly bitmask as a JSON array: e.g. ["novel","rare"].
void FlagsToStr(std::uint32_t flags, char* out, size_t cap);

// Format an absolute code address as "engine2+0xRVA" / "client+0xRVA" /
// "0x<absolute>" depending on which module (if any) contains it.
void FormatAddrRva(std::uintptr_t addr, char* out, size_t cap);

// One NDJSON line per ring entry. event is "msg" or "anom".
void WriteEntryJson(FILE* fp, const MsgEntry& e, const char* event);

// Append a "session" event line to session.log (printf-style fmt).
void WriteSessionEvent(const char* fmt, ...);

// Regenerate summary.txt with current state. Called on every disconnect and on
// DLL detach. session_ended controls whether the "ended" field shows a real
// timestamp or "(still running)".
void WriteSummary(bool session_ended);
