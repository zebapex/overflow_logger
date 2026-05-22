# overflow_logger

A passive netmessage logger for CS2 used to diagnose the live matchmaking exploit that kicks everyone in a match with the message **"Overflow error."** It hooks three engine functions, records recent incoming netmessages into an in-memory ring buffer, and dumps that buffer to disk whenever you get disconnected. When the exploit fires, the logged messages immediately before the kick are the smoking gun.

The DLL is read-only with respect to game state — it observes, it doesn't modify. It also doesn't touch your VAC status or interact with anti-cheat (no game-code modification, no input injection, no memory writes to game data).

---

## Install

The release zip contains Three files — keep them together in the same folder:

```
overflow_logger.dll      ← what gets loaded into CS2
Injector-x64.exe         ← the injector (manual-map, SEH-aware)
injector.cfg             ← preset target = cs2.exe
```

Steps:

1. Extract the zip somewhere convenient (Desktop is fine).
2. Start CS2 normally. Wait until you're at the main menu.
3. **Drag `overflow_logger.dll` onto `Injector-x64.exe`.** The bundled `injector.cfg` already points the injector at `cs2.exe`, so no command line is needed.
   *(Alternative if you prefer the command line: `Injector-x64.exe overflow_logger.dll cs2.exe`)*
4. Within ~1 second you should see a popup: **"overflow_logger v1.5 attached successfully."** That confirms all 3 hooks installed and the logger is now capturing.
5. If you instead see **"HOOKS FAILED"**, CS2 has likely been updated since this build and the patterns need refreshing — notify the developer and include the session folder named in the popup.
6. Play matches normally. Join the lobby/server where you expect the exploit to fire.

There is no in-game UI, no console output, no FPS impact. The logger writes ~500KB–1MB per match to disk and consumes a few MB of RAM.

**Why this injector?** It uses manual-map injection (the DLL is mapped into the process without going through `LoadLibrary`), which is more reliable for game processes than off-the-shelf injectors and supports x64 structured exception handling — which `overflow_logger` relies on heavily for safe memory reads. Other injectors (Xenos, Process Hacker, etc.) may also work but are untested with this build.

---

## Where the data goes

```
C:\cs2_overflow_log\
  session-20260522-014950-pid18576\
    summary.txt            ← READ THIS FIRST
    session.log
    anomalies.ndjson
    disconnect-*.ndjson
```

A new `session-...` folder is created **each time you launch CS2** (timestamp + pid). Old sessions are kept until you delete them.

---

## When you get kicked: how to tell if you caught it

1. Open the most recent `session-...` folder.
2. Open `summary.txt`.
3. Look near the top:
   - If you see `EXPLOIT LIKELY CAPTURED -- please send this whole folder back` → **YOU GOT IT.** Skip to the next section.
   - If `EXPLOIT LIKELY CAPTURED?  NO` → this session didn't catch the exploit. The kick may have been a normal disconnect (server issue, your own quit, etc.).

The `summary.txt` also lists every disconnect you had with its reason name. Reason **5** (`NETWORK_DISCONNECT_OVERFLOW`) is the "Overflow error." kick we're hunting. Reasons 18–25 are also overflow-related (specific buffer overruns) and worth reporting.

---

## What to send back

**Zip the entire `session-...` folder** (right-click → Send to → Compressed folder). Send it via whatever channel you got the build from.

**Do not edit, redact, or "clean up" the files.** The hex dumps look scary but contain no Steam credentials, passwords, or chat. They contain:
- Network message type IDs + first 1024 bytes of each message's in-memory representation
- Disconnect reason codes
- Steam IDs of players you were in the lobby/match with (visible in protobuf previews — these are public anyway)
- No keystrokes, no game state outside netmessage traffic, no Steam tokens

If you're worried about a specific player's name appearing, that's fine to redact — but please **don't redact hex blocks** because that's where the exploit payload would be.

---

## Verifying the logger is working

After the attach popup, check `session.log` in the session folder. You should see lines like:
```
"overflow_logger v1.5 attached pid=18576"
"engine2.dll base=..."
"Disconnect found @ ..."   → "Disconnect hooked OK"
"NetDispatch found @ ..."  → "NetDispatch hooked OK"
"BitbufErr found @ ..."    → "BitbufErr hooked OK"
"ReasonNameResolver @ ..."
"overflow_logger ready ..."
```

If you see `PATTERN MISS: <name>` instead, that specific hook didn't install (CS2 was updated). The popup will have already told you this.

After a few seconds in-game, `anomalies.ndjson` should start filling with "novel" and "rare" message-type entries (this is normal — most new type IDs are unusual but harmless during the first few seconds of a session).

---

## Troubleshooting

- **No popup on injection** → the DLL didn't load. Check that:
  - `injector.cfg` is in the same folder as `Injector-x64.exe` (it should contain just the line `cs2.exe`).
  - CS2 is actually running (at main menu) when you drag the DLL.
  - You're dragging `overflow_logger.dll` (not the injector!) onto `Injector-x64.exe`.
  - `C:\cs2_overflow_log\` is writable (try creating it manually first, or run as Administrator).
- **Injector window opens then closes immediately, no popup** → the injector ran but the DLL didn't fully attach. Open a command prompt in the folder and run `Injector-x64.exe overflow_logger.dll cs2.exe` to see error output.
- **Popup says HOOKS FAILED** → CS2 was updated since this build. Notify the developer with the session folder named in the popup.
- **No session folder created** → `C:\` isn't writable. Try running CS2 as Administrator, or notify the developer to change the output path.
- **Logger crashes the game** → file an issue with the session folder. v1.5 has been tested across multiple load-into-game sessions without crashes.

---

## Privacy

Everything the logger captures is **incoming traffic from the Valve matchmaking server to your client**. It does not see, capture, or transmit:
- Your Steam password or session tokens
- Your keystrokes, mouse movements, or microphone input
- Game state outside netmessages (entity positions, player names, etc., only insofar as they appear in already-received netmessages)
- Anything from outside the cs2.exe process

What it DOES see and log:
- Type IDs and byte previews of every netmessage CS2 receives
- Disconnect reasons and times
- Steam IDs of fellow lobby/server members (these are public)

Output stays local in `C:\cs2_overflow_log\`. Nothing is uploaded automatically — only what you choose to zip and send back.

---

## Build info

- **Version:** v1.5
- **Source:** `src/main.cpp`
- **Hooks:** 3 engine2.dll functions via MinHook
- **Output budget:** ~500KB/match, ~5MB ring memory per process

Tested against the current CS2 build (engine2.dll loaded at default address). If Valve pushes a major update, hook patterns may need re-fingerprinting in IDA — you'll be notified via the HOOKS FAILED popup.
